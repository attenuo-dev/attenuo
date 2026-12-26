//! The checkpoint sink (`[audit.sink]`, SR-21): ships every signed audit checkpoint off the
//! host as soon as it is created.
//!
//! Why: a checkpoint is signed with the server's own issuer key. An attacker who holds the
//! host and that key can rewrite the SQLite log and sign new checkpoints over the rewritten
//! history; an export of it verifies against the JWKS. A copy that already left the host
//! cannot be rewritten, and `attenuo audit verify --file <export> --checkpoints <shipped>`
//! reports any checkpoint signed again after it was shipped
//! ([`attenuo_audit::cross_check`]).
//!
//! How: the log's `on_created` hook runs after the commit that wrote the checkpoint was synced
//! (SR-50) and calls [`SinkHandle::push`], which only queues. The queue is bounded
//! (`queue_capacity`); when it is full the oldest queued checkpoint that a later checkpoint of
//! the same chain covers is dropped (a later checkpoint covers the entries an earlier one of
//! its chain does, never another chain's), and `attenuo_audit_sink_dropped_total` counts it.
//! A chain's newest queued checkpoint is never dropped, so with many chains the queue can
//! hold more than its capacity: one checkpoint a chain at most beyond it. A prune's anchor is
//! never dropped (see below). One background thread, with its own
//! single-threaded Tokio runtime, delivers the queue in order. A failed delivery is retried
//! with exponential backoff and full jitter between half and all of the delay (`initial_backoff_ms`
//! doubling up to `max_backoff_seconds`) until it succeeds; it is never skipped, so a sink
//! that keeps failing holds the queue until it fills. [`SinkHandle::status`] says the sink is
//! degraded (on `/readyz`) when the queue is full or the oldest undelivered checkpoint is older
//! than `max_lag_seconds`.
//!
//! That queue is the default chain's. Each tenant chain's checkpoints and anchors go through
//! a lane of their own (ADR-0039 section 7): a queue with the same limits, its own delivery
//! thread and its own deliverer, started at the chain's first item. A receiver that keeps
//! refusing one chain holds up that chain only. The depth gauge is the default chain's queue;
//! the sink reads as degraded when any lane is.
//!
//! Three deliverers: [`WebhookDeliver`] (`POST`, any 2xx), [`FileDeliver`] (append one JSON
//! line, `fsync`), and [`S3Deliver`] (`PUT` with AWS Signature Version 4, implemented here on
//! `ring` HMAC and `sha2`). The webhook and S3 clients check the receiver's certificate against
//! the built-in web PKI roots plus the CA certificates of `ca_pem_path`, read once at start;
//! the S3 credentials are read once at start too, and nothing refreshes them.
//!
//! A prune of the log (`[audit.retention]`, ADR-0015) ships its signed anchor through the same
//! queue, as a [`ShippedAnchor`] envelope ([`Shipped::Anchor`]): one more webhook `POST`,
//! file line or S3 object
//! (`<prefix>anchor-<through_seq, 20 digits>-<first 16 hex of anchor_sha256>.json`).
//! [`SinkHandle::delivered_through`] is the highest checkpoint seq known to be delivered (since
//! start, or noted before it), which the prune's "sink caught up" guard reads. An anchor is
//! never dropped from a full queue ([`QueueItem::keep`]) and, like a checkpoint, never given up: a receiver that refuses
//! it holds every later checkpoint behind it, and the sink goes degraded. Each delivery is
//! told to [`CheckpointSink::on_anchor_delivered`] (the server records the anchor's
//! `shipped_at`), and the server queues again at start-up any anchor not delivered yet.
//!
//! On one node the log calls the anchor hook of a prune whose commit was confirmed before
//! the checkpoint hook for any checkpoint at or past its record, and after the anchor hook of
//! an earlier prune of the chain whose commit was confirmed. A checkpoint that the prune
//! itself signs before its record goes before the anchor. A checkpoint of the head that the
//! signer stored just before the prune can still come after the anchor, and nothing orders
//! what two nodes or two handles on the log queue.
//!
//! An anchor can also be queued from the log, and then the sink keeps the order. An anchor goes
//! ahead of the queued checkpoints of its chain at or past its record
//! ([`QueueItem::goes_before`]). When the job of `sink/owed.rs` queues one first, the prune's own
//! hook returns only once it is in the queue ([`SinkHandle::push_anchor`]). What the last
//! process or the last leader left is read before the chain's first delivery: on the only node
//! of a store the default chain's anchors are queued before the log's signer starts, a gated
//! sink puts them first in each new term, and a lane reads its chain's when its thread starts
//! and in each new term ([`CheckpointSink::on_lane_start`]). The lanes take turns: one reads at
//! a time, for all that wait. A lane whose read failed delivers nothing and tries again, for a
//! minute or until the queue stops ([`Settle::first`]).
//!
//! Three cases are left, and the job queues the anchor at its next run that can read it: an
//! anchor whose prune's `COMMIT` failed and was stored all the same, one that a lane could not
//! read before it went on, and one of the default chain that a new term could not read, for
//! which nothing waits.
//!
//! The queues are in memory only. What the log signed and no delivery is known of, of any
//! chain, is read from the log and queued again by a job of its own (`sink/owed.rs`).
//!
//! The queue itself ([`Queue`]) is generic over what it carries, so the approval notifier
//! (`[approvals.notify]`) and the revocation notifier (`[leases.notify]`), both in
//! [`crate::notify`], run on the same code with their own metrics and one difference: a
//! notification is given up after `max_attempts` ([`QueueRole::give_up`]), where a checkpoint
//! never is.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use attenuo_audit::{Anchor, Checkpoint, ShippedAnchor, ShippedCheckpoint};
use sha2::{Digest, Sha256};

use crate::cloud::aws::sigv4::signed_host;
#[cfg(test)]
use crate::cloud::aws::sigv4::sigv4_canonical_request;
use crate::cloud::aws::xml::error_code as s3_error_code_of;
use crate::config::{SinkKind, SinkSection, SINK_TOKEN_ENV};
use crate::metrics::Metrics;

pub(crate) mod owed;
pub mod reference;

// SigV4 is shared with the cloud signers (`crate::cloud::aws`); these names stay here for the
// sink's users.
pub use crate::cloud::aws::sigv4::{
    amz_date, sigv4_authorization, uri_encode, AwsCredentials as S3Credentials, SigV4Request,
};

/// A (term, epoch) pair the node served (`crate::cluster::Workers`).
type Term = (u64, u64);

/// What of its chain a checkpoint or an anchor ships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    anchor: bool,
    seq: u64,
    digest: String,
}

impl Mark {
    /// Whether an item so marked leaves nothing of `owed` to ship: it is the same item, or a
    /// later checkpoint, which covers the entries an earlier one does.
    fn covers(&self, owed: &Self) -> bool {
        self == owed || (!self.anchor && !owed.anchor && self.seq > owed.seq)
    }
}

/// What a queue did with an item it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Put {
    /// Queued now.
    Queued,
    /// Not queued: this term's queue has it, or a later checkpoint, waiting or on its way, or
    /// it delivered a later one.
    Held,
    /// Not queued: this very item was delivered in this term.
    Delivered,
}

/// What the checkpoint sink ships: a signed checkpoint, or the signed anchor of a prune.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shipped {
    /// A checkpoint, as [`ShippedCheckpoint`].
    Checkpoint(ShippedCheckpoint),
    /// A prune's anchor, as [`ShippedAnchor`].
    Anchor(ShippedAnchor),
}

impl Shipped {
    /// The canonical JSON bytes (the webhook body, the S3 object).
    pub fn to_canonical_json(&self) -> Vec<u8> {
        match self {
            Self::Checkpoint(c) => c.to_canonical_json(),
            Self::Anchor(a) => a.to_canonical_json(),
        }
    }

    /// One JSONL line, newline included (the file sink).
    pub fn to_line(&self) -> String {
        match self {
            Self::Checkpoint(c) => c.to_line(),
            Self::Anchor(a) => a.to_line(),
        }
    }

    /// The tenant whose chain this belongs to: `None` for the default chain (plan PR 5, part
    /// 5c). A tenant's items go under a place of their own in the sink.
    pub fn tenant(&self) -> Option<&str> {
        match self {
            Self::Checkpoint(c) => c.checkpoint.tenant.as_deref(),
            Self::Anchor(a) => a.anchor.tenant.as_deref(),
        }
    }

    /// The checkpoint, when this is one.
    pub fn checkpoint(&self) -> Option<&ShippedCheckpoint> {
        match self {
            Self::Checkpoint(c) => Some(c),
            Self::Anchor(_) => None,
        }
    }
}

/// Delivers one queued item (a shipped checkpoint or anchor unless named). `Err` is retried.
#[async_trait]
pub trait Deliver<T: Sync = Shipped>: Send + Sync {
    /// Deliver `item` once. `Err` carries the failure for the log and `last_error`; the queue
    /// retries after a backoff, or gives up as its [`QueueRole`] says.
    async fn deliver(&self, item: &T) -> Result<(), String>;
}

/// What a [`Queue`] carries.
pub trait QueueItem: Send + Sync + 'static {
    /// Names the item in log lines. Never secret.
    fn log_id(&self) -> String;

    /// Failed attempts made before the item was queued: an approval notice reloaded from the
    /// outbox after a restart. They count towards [`QueueRole::give_up`]. Default 0.
    fn attempts(&self) -> u32 {
        0
    }

    /// Never dropped from a full queue: a push onto a full queue drops the oldest item that
    /// is not kept instead, and when every queued item is kept the queue grows past its
    /// capacity. Default false.
    fn keep(&self) -> bool {
        false
    }

    /// The group whose later item covers this one: a full queue drops an item only in favour
    /// of a later item (queued, or the one pushed) of the same group, so each group's newest
    /// stays. Default: one group for every item, so the oldest goes.
    fn group(&self) -> String {
        String::new()
    }

    /// What of its chain the item ships, for a queue that is asked whether it has it already
    /// (`QueueHandle::push_owed`). `None` for an item that is never asked about.
    fn mark(&self) -> Option<Mark> {
        None
    }

    /// Whether this item must be delivered before `other`, also when `other` was queued first.
    /// Default false: items go in the order they were queued.
    fn goes_before(&self, other: &Self) -> bool {
        let _ = other;
        false
    }
}

/// What became of a queued item, told to the queue's [`Settle`] hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// Delivered.
    Delivered,
    /// Attempt number `attempts` failed; the next one follows in `wait`.
    Retry {
        /// Failed attempts so far, this one and any made before the item was queued included.
        attempts: u32,
        /// Delay before the next attempt.
        wait: Duration,
    },
    /// Every attempt failed ([`QueueRole::give_up`]): dropped.
    GaveUp {
        /// Failed attempts in all, any made before the item was queued included.
        attempts: u32,
    },
    /// Dropped from a full queue before delivery.
    Dropped,
}

/// Told what became of each item, for a queue whose items are also kept elsewhere (the
/// approval notice outbox, [`crate::notify`]). Runs on the delivery thread, before the
/// delivered and failure counters move; [`Settled::Dropped`] runs on the thread that pushed.
/// Never called for an item left queued at shutdown: it stays wherever the hook keeps it.
pub trait Settle<T>: Send + Sync + std::fmt::Debug {
    /// How one attempt to deliver `item` ended, or that it was dropped from a full queue.
    fn settled(&self, item: &T, how: Settled);

    /// Items kept elsewhere that wait for room in the queue, oldest first, at most `room`
    /// (the approval notices a restart left open, SR-93). The delivery thread asks each time
    /// it finds the queue empty, outside the lock, for at most half the capacity (SR-98), and
    /// puts what it gets at the front, so they go before anything queued meanwhile. Default:
    /// none.
    fn refill(&self, room: usize) -> Vec<T> {
        let _ = room;
        Vec::new()
    }

    /// After a [`refill`](Settle::refill) that returned nothing: `Some(wait)` when the
    /// delivery thread is to ask again after `wait` even with nothing pushed (items wait
    /// elsewhere but could not be read for now, or the hook looks again now and then). A
    /// gated queue keeps to `wait` too: it looks at the term meanwhile, and a new term or a
    /// push asks at once. Called with the queue locked, so it must answer at once. Default:
    /// `None`, ask again only when something is pushed.
    fn refill_again(&self) -> Option<Duration> {
        None
    }

    /// A gated queue ([`Queue::gate`]) entered the term `term`: the items queued in an earlier
    /// term are no longer this node's to deliver. `clear` drops them from the queue, and the
    /// hook rebuilds what is owed from where it keeps the items (the outbox, the log), under
    /// [`crate::cluster::Scope::Term`] of `term`. The items it returns go at the front, oldest
    /// first. A hook that holds its own lock while it queues takes that lock around `clear`,
    /// so nothing of the new term is queued twice. Default: `clear`, nothing rebuilt.
    fn begin_term(&self, term: (u64, u64), clear: &dyn Fn()) -> Vec<T> {
        let _ = term;
        clear();
        Vec::new()
    }

    /// Items kept elsewhere that may have to go before what the queue holds
    /// ([`QueueItem::goes_before`]). The delivery thread asks before it delivers anything: when
    /// it starts, and for a gated queue in each term it enters, after
    /// [`begin_term`](Self::begin_term) and under that term's scope. It asks outside the lock,
    /// so the hook may read from disk. Each item is queued as a push queues it, unless the
    /// queue has it. A hook that waits for others asks `over` now and then, and gives up the
    /// wait once it says that the queue stops or that `term` has ended. Default: none.
    ///
    /// # Errors
    ///
    /// When the items could not be read. The delivery thread asks again after the queue's
    /// backoff, and delivers nothing before that, for at most
    /// [`first_within`](Self::first_within).
    fn first(&self, term: Option<(u64, u64)>, over: &dyn Fn() -> bool) -> Result<Vec<T>, String> {
        let _ = (term, over);
        Ok(Vec::new())
    }

    /// How long after a first failed read of [`first`](Self::first) the delivery thread still
    /// tries before it goes on without.
    fn first_within(&self) -> Duration {
        owed::EVERY
    }
}

impl QueueItem for Shipped {
    fn log_id(&self) -> String {
        let id = match self {
            Self::Checkpoint(c) => format!("checkpoint seq {}", c.checkpoint.seq),
            Self::Anchor(a) => format!("anchor through seq {}", a.anchor.through_seq),
        };
        match self.tenant() {
            Some(t) => format!("{id} of tenant {t}"),
            None => id,
        }
    }

    /// A prune's anchor is the only copy off the host of where the log starts: it is never
    /// dropped (ADR-0015).
    fn keep(&self) -> bool {
        matches!(self, Self::Anchor(_))
    }

    /// A later checkpoint covers the entries of an earlier one of the same chain only: one
    /// chain's checkpoints never push out another chain's newest.
    fn group(&self) -> String {
        self.tenant().unwrap_or_default().to_owned()
    }

    fn mark(&self) -> Option<Mark> {
        Some(match self {
            Self::Checkpoint(c) => Mark {
                anchor: false,
                seq: c.checkpoint.seq,
                digest: c.checkpoint.head_hash.clone(),
            },
            Self::Anchor(a) => Mark {
                anchor: true,
                seq: a.anchor.through_seq,
                digest: a.anchor.through_hash.clone(),
            },
        })
    }

    /// A prune's anchor goes before the checkpoints of its chain at or past the prune's record,
    /// and before the anchors of the chain's later prunes.
    fn goes_before(&self, other: &Self) -> bool {
        let Self::Anchor(a) = self else { return false };
        let prune = a.anchor.prune_seq;
        self.tenant() == other.tenant()
            && match other {
                Self::Checkpoint(c) => c.checkpoint.seq >= prune,
                Self::Anchor(o) => o.anchor.prune_seq > prune,
            }
    }
}

/// Which queue this is: where its log lines and metrics go, and whether it gives up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRole {
    /// `[audit.sink]`: retried until delivered.
    Checkpoints,
    /// `[approvals.notify]`: given up after this many failed attempts (at least 1).
    ApprovalNotices {
        /// The `[approvals.notify]` attempt limit; 0 counts as 1.
        max_attempts: u32,
    },
    /// `[leases.notify]`: given up after this many failed attempts (at least 1).
    LeaseNotices {
        /// The `[leases.notify]` attempt limit; 0 counts as 1.
        max_attempts: u32,
    },
}

impl QueueRole {
    /// The config section, as log lines name it.
    pub fn section(self) -> &'static str {
        match self {
            Self::Checkpoints => "[audit.sink]",
            Self::ApprovalNotices { .. } => "[approvals.notify]",
            Self::LeaseNotices { .. } => "[leases.notify]",
        }
    }

    fn thread_name(self) -> &'static str {
        match self {
            Self::Checkpoints => "attenuo-ckpt-sink",
            Self::ApprovalNotices { .. } => "attenuo-approval-notify",
            Self::LeaseNotices { .. } => "attenuo-lease-notify",
        }
    }

    /// After how many failed attempts an item is dropped; `None` retries forever.
    pub fn give_up(self) -> Option<u32> {
        match self {
            Self::Checkpoints => None,
            Self::ApprovalNotices { max_attempts } | Self::LeaseNotices { max_attempts } => {
                Some(max_attempts.max(1))
            }
        }
    }

    /// The counters of a notifier's queue: `own` when the queue has its own (a tenant's
    /// notifier, [`QueueOwner`]), else the platform's; `None` for the checkpoint sink.
    fn notify<'a>(
        self,
        m: &'a Metrics,
        own: Option<&'a crate::metrics::NotifyCounters>,
    ) -> Option<&'a crate::metrics::NotifyCounters> {
        match self {
            Self::Checkpoints => None,
            Self::ApprovalNotices { .. } => Some(own.unwrap_or_else(|| m.approval_notify())),
            Self::LeaseNotices { .. } => Some(own.unwrap_or_else(|| m.lease_notify())),
        }
    }

    fn delivered(self, m: &Metrics, own: Option<&crate::metrics::NotifyCounters>) {
        match self.notify(m, own) {
            None => m.audit_sink_delivered(),
            Some(n) => n.delivered(),
        }
    }

    fn failed(self, m: &Metrics, own: Option<&crate::metrics::NotifyCounters>) {
        match self.notify(m, own) {
            None => m.audit_sink_failure(),
            Some(n) => n.failure(),
        }
    }

    fn dropped(self, m: &Metrics, own: Option<&crate::metrics::NotifyCounters>) {
        match self.notify(m, own) {
            None => m.audit_sink_dropped(),
            Some(n) => n.dropped(),
        }
    }

    fn gauges(
        self,
        m: &Metrics,
        own: Option<&crate::metrics::NotifyCounters>,
        depth: u64,
        oldest: Option<SystemTime>,
    ) {
        match self.notify(m, own) {
            None => m.audit_sink_queue(depth, oldest),
            Some(n) => n.queue(depth),
        }
    }
}

/// Whose queue it is, beyond its role: a tenant's notifier counts in its own series and runs
/// its store work as background work ([`attenuo_audit::BackgroundJob`]); the platform's
/// queues use [`QueueOwner::default`].
#[derive(Debug, Default)]
pub struct QueueOwner {
    /// The notifier counters of the queue's tenant; `None` for the platform's.
    pub counters: Option<Arc<crate::metrics::NotifyCounters>>,
    /// The kind of background work the delivery thread runs as; `None` for the platform's.
    pub job: Option<attenuo_audit::BackgroundJob>,
    /// The queue sets no depth gauge: a tenant chain's lane of the checkpoint sink, whose
    /// depth is not the sink's (`audit_sink_queue_depth` is the default chain's lane).
    pub quiet: bool,
    /// The tenant the queue delivers for (`None` for the platform's): every line its delivery
    /// thread logs carries it, in a `tenant` span (`tenant_span`).
    pub tenant: Option<String>,
}

/// The span a tenant's thread runs in, so that each line it logs names the tenant
/// (`tenant=<name>`); none for the platform's threads.
pub(crate) fn tenant_span(tenant: Option<&str>) -> tracing::Span {
    match tenant {
        Some(t) => tracing::info_span!("tenant", tenant = %t),
        None => tracing::Span::none(),
    }
}

/// Exponential backoff with jitter: attempt `n` (from 0) waits a uniformly random time
/// between half and all of `min(initial * 2^n, max)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The ceiling of the first retry.
    pub initial: Duration,
    /// The most any retry waits.
    pub max: Duration,
}

impl Backoff {
    /// The ceiling for attempt `n`, before jitter.
    pub fn ceiling(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.max)
    }

    /// The delay for attempt `n`, with `unit` in `[0, 1)` choosing where in
    /// `[ceiling/2, ceiling]` it lands.
    pub fn delay(&self, attempt: u32, unit: f64) -> Duration {
        let c = self.ceiling(attempt);
        let half = c / 2;
        half + (c - half).mul_f64(unit.clamp(0.0, 1.0))
    }
}

/// A cheap source of jitter (splitmix64); not for anything secret.
#[derive(Debug)]
pub(crate) struct Jitter(u64);

impl Jitter {
    pub(crate) fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            // The low 64 bits of the clock are the seed.
            .map_or(0, |d| {
                u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or_default()
            });
        Self(seed ^ u64::from(std::process::id()).rotate_left(32))
    }

    pub(crate) fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Queue limits and timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkLimits {
    /// Most items queued; pushing onto a full queue drops the oldest that a later item of its
    /// group covers ([`QueueItem::group`]).
    pub capacity: usize,
    /// Lag (or failing time) past which [`SinkStatus::degraded`] is set.
    pub max_lag: Duration,
    /// Retry delays.
    pub backoff: Backoff,
}

impl SinkLimits {
    /// The limits `[audit.sink]` sets: `queue_capacity`, `max_lag_seconds`,
    /// `initial_backoff_ms`, `max_backoff_seconds`.
    pub fn from_config(cfg: &SinkSection) -> Self {
        Self {
            capacity: cfg.queue_capacity,
            max_lag: Duration::from_secs(cfg.max_lag_seconds),
            backoff: Backoff {
                initial: Duration::from_millis(cfg.initial_backoff_ms),
                max: Duration::from_secs(cfg.max_backoff_seconds),
            },
        }
    }
}

#[derive(Debug)]
struct Queued<T> {
    item: T,
    since: Instant,
    since_wall: SystemTime,
    /// The term the item was queued in (a gated queue); `None` otherwise.
    term: Option<(u64, u64)>,
}

#[derive(Debug)]
struct State<T> {
    queue: VecDeque<Queued<T>>,
    /// The item being delivered.
    in_flight: Option<InFlight>,
    /// First failure since the last successful delivery; cleared on success.
    failing_since: Option<Instant>,
    last_error: Option<String>,
    /// Shutting down: deliver what is queued until this deadline, then stop.
    stop_at: Option<Instant>,
    /// A gated queue: the term its items belong to, set by the delivery thread when it enters
    /// a term ([`Settle::begin_term`]); `None` before the first.
    term: Option<(u64, u64)>,
    /// A delivery thread was started and has not ended.
    running: bool,
    /// The lane of a tenant no longer served ([`Queue::retire`]): what it holds once no thread
    /// runs is dropped.
    retired: bool,
    /// The term the node served when the queue was retired (a gated queue).
    retired_in: Option<(u64, u64)>,
    /// What was delivered in the newest term that anything was delivered in: its newest
    /// checkpoint, and its anchors, one for each prune.
    delivered: (Option<(u64, u64)>, Vec<Mark>),
}

/// The item being delivered: when it was queued, in which term, and what it ships.
#[derive(Debug)]
struct InFlight {
    since: Instant,
    since_wall: SystemTime,
    term: Option<(u64, u64)>,
    mark: Option<Mark>,
}

impl<T: QueueItem> State<T> {
    /// What this queue has, in `term`, of the item `owed` ([`Put`]): the item itself, or one
    /// that covers it.
    fn has(&self, owed: &Mark, term: Option<(u64, u64)>) -> Put {
        self.has_by(owed, term, Mark::covers)
    }

    /// [`has`](Self::has), with `by` saying which item leaves nothing of `owed` to ship.
    fn has_by(
        &self,
        owed: &Mark,
        term: Option<(u64, u64)>,
        by: impl Fn(&Mark, &Mark) -> bool,
    ) -> Put {
        let covers = |of: Option<(u64, u64)>, mark: Option<&Mark>| {
            of == term && mark.is_some_and(|m| by(m, owed))
        };
        let sending = self.in_flight.as_ref();
        if sending.is_some_and(|f| covers(f.term, f.mark.as_ref()))
            || self
                .queue
                .iter()
                .any(|q| covers(q.term, q.item.mark().as_ref()))
        {
            return Put::Held;
        }
        let (of, marks) = &self.delivered;
        if *of == term && marks.contains(owed) {
            Put::Delivered
        } else if marks.iter().any(|m| covers(*of, Some(m))) {
            Put::Held
        } else {
            Put::Queued
        }
    }

    /// The item in flight was delivered: nothing is in flight now.
    fn note_delivered(&mut self) {
        let sent = self.in_flight.take();
        let Some((term, mark)) = sent.and_then(|f| Some((f.term, f.mark?))) else {
            return;
        };
        let (of, marks) = &mut self.delivered;
        if *of != term {
            *of = term;
            marks.clear();
        }
        if !marks.iter().any(|m| m.covers(&mark)) {
            marks.retain(|m| !mark.covers(m));
            marks.push(mark);
        }
    }

    /// Queue `q` behind what is queued, but before the first item it must go before
    /// ([`QueueItem::goes_before`]).
    fn place(&mut self, q: Queued<T>) {
        let at = self.queue.iter().position(|o| q.item.goes_before(&o.item));
        self.queue.insert(at.unwrap_or(self.queue.len()), q);
    }

    /// Put `items` of `term` before everything queued, in order, but for those the queue has
    /// in that term already ([`has`](Self::has)). An item goes behind a queued one that must
    /// go before it ([`QueueItem::goes_before`]).
    fn put_front(&mut self, items: Vec<T>, term: Option<(u64, u64)>) {
        let (since, since_wall) = (Instant::now(), SystemTime::now());
        let new: Vec<T> = items
            .into_iter()
            .filter(|i| i.mark().is_none_or(|m| self.has(&m, term) == Put::Queued))
            .collect();
        let mut at = 0;
        for item in new {
            let behind = self.queue.iter().rposition(|o| o.item.goes_before(&item));
            at = at.max(behind.map_or(0, |i| i + 1));
            let q = Queued {
                item,
                since,
                since_wall,
                term,
            };
            self.queue.insert(at, q);
            at += 1;
        }
    }
}

impl<T> Default for State<T> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            in_flight: None,
            failing_since: None,
            last_error: None,
            stop_at: None,
            term: None,
            running: false,
            retired: false,
            retired_in: None,
            delivered: (None, Vec::new()),
        }
    }
}

#[derive(Debug)]
struct Shared<T> {
    state: Mutex<State<T>>,
    wake: Condvar,
    limits: SinkLimits,
    role: QueueRole,
    metrics: Arc<Metrics>,
    /// The queue's own counters, when it has them ([`QueueOwner`]).
    own: Option<Arc<crate::metrics::NotifyCounters>>,
    /// No depth gauge ([`QueueOwner::quiet`]).
    quiet: bool,
    /// Told what became of each item, when set.
    settle: Option<Box<dyn Settle<T>>>,
    /// Test hook: delivered items, by count.
    delivered: AtomicU64,
    /// The node's terms, for a gated queue ([`Queue::gate`]): each item is delivered only in
    /// the term it was queued in, under that term's scope.
    gate: std::sync::OnceLock<crate::cluster::Workers>,
}

impl<T> Shared<T> {
    fn settled(&self, item: &T, how: Settled) {
        if let Some(s) = &self.settle {
            s.settled(item, how);
        }
    }

    /// Ask the hook for waiting items: at most half the capacity, so that items pushed while
    /// the batch is delivered find room instead of pushing the batch out of a full queue (and
    /// the queue does not read as full the whole time a backlog drains, SR-98).
    fn refill(&self) -> Vec<T> {
        self.settle
            .as_ref()
            .map_or_else(Vec::new, |s| s.refill(refill_room(self.limits.capacity)))
    }

    /// The hook's wait before it is asked again after an empty refill ([`Settle::refill_again`]).
    fn refill_again(&self) -> Option<Duration> {
        self.settle.as_ref().and_then(|s| s.refill_again())
    }

    fn oldest(st: &State<T>) -> Option<(Instant, SystemTime)> {
        st.in_flight
            .as_ref()
            .map(|f| (f.since, f.since_wall))
            .or_else(|| st.queue.front().map(|q| (q.since, q.since_wall)))
    }

    /// Refresh the depth and oldest-undelivered gauges. Call with the lock held.
    fn gauges(&self, st: &State<T>) {
        if self.quiet {
            return;
        }
        self.role.gauges(
            &self.metrics,
            self.own.as_deref(),
            st.queue.len() as u64,
            Self::oldest(st).map(|(_, wall)| wall),
        );
    }
}

impl<T: QueueItem> Shared<T> {
    /// Count and log as dropped what a retired queue holds once no thread runs that could
    /// deliver it, the item in hand too. Gated, the items of the term served at the retire
    /// count, also when that term is over by now: no other node sends them while the tenant is
    /// not served. Those of a term that was over before are not counted, since this node could
    /// not send them any more: the next leader does only if it serves the tenant. Call with the
    /// lock held, when the queue is retired and when its thread ends: the later of the two
    /// finds what is left.
    fn drop_left(&self, st: &mut State<T>, tenant: Option<&str>) {
        if !st.retired || st.running {
            return;
        }
        let (gated, at) = (self.gate.get().is_some(), st.retired_in);
        let in_hand = st.in_flight.take().map(|f| f.term);
        let left = st.queue.drain(..).map(|q| q.term).chain(in_hand);
        let (counts, earlier): (Vec<_>, Vec<_>) =
            left.partition(|term| !gated || (at.is_some() && *term == at));
        let (dropped, earlier) = (counts.len(), earlier.len());
        for _ in 0..dropped {
            self.role.dropped(&self.metrics, self.own.as_deref());
        }
        if dropped > 0 {
            tracing::error!(
                tenant,
                dropped,
                "{} the lane of a tenant no longer served ended: what it still held is dropped",
                self.role.section()
            );
        }
        if earlier > 0 {
            tracing::info!(
                tenant,
                items = earlier,
                "{} the lane of a tenant no longer served ended with items of an earlier term: \
                 not counted as dropped",
                self.role.section()
            );
        }
    }
}

/// Held by a delivery thread while it runs, so that its end is noted also when it panics.
struct Running<T: QueueItem> {
    shared: Arc<Shared<T>>,
    tenant: Option<String>,
}

impl<T: QueueItem> Drop for Running<T> {
    fn drop(&mut self) {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.running = false;
        self.shared.drop_left(&mut st, self.tenant.as_deref());
    }
}

/// Whether the sink keeps up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkStatus {
    /// Items waiting for delivery, not counting the one in flight.
    pub queued: usize,
    /// The queue's capacity ([`SinkLimits::capacity`]).
    pub capacity: usize,
    /// Age of the oldest item not yet delivered (zero when none).
    pub lag: Duration,
    /// How long deliveries have been failing (since the last success).
    pub failing_for: Option<Duration>,
    /// The error of the last failed attempt, cleared by a success.
    pub last_error: Option<String>,
    /// The queue is full, or `lag` (or `failing_for`) exceeds `max_lag_seconds`.
    pub degraded: bool,
}

/// The end of a [`Queue`] that producers push into. Cheap to clone.
#[derive(Debug)]
pub struct QueueHandle<T> {
    shared: Arc<Shared<T>>,
}

impl<T> Clone for QueueHandle<T> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<T: QueueItem> QueueHandle<T> {
    /// Queue `item` for delivery, unless this very item is here already or was delivered in this
    /// term ([`QueueItem::mark`]). Never blocks on the network or on disk. When the queue is
    /// full the oldest queued item that is not [kept](QueueItem::keep) and that a later item
    /// of its [group](QueueItem::group) covers is dropped and counted; with none, the queue
    /// grows past its capacity. It goes behind what is queued, but before an item it must go
    /// before ([`QueueItem::goes_before`]).
    pub fn push(&self, item: T) {
        let term = self
            .shared
            .gate
            .get()
            .and_then(crate::cluster::Workers::term);
        // What the log reads as owed can be queued before the hook that announces it runs.
        self.put(item, term, |st, (mark, term)| {
            mark.map_or(Put::Queued, |m| st.has_by(&m, term, Mark::eq))
        });
    }

    /// [`push`](Self::push) for an item of `term`: a gated queue delivers it only in that
    /// term, and drops it at the next one (the hook then rebuilds what is owed).
    pub(crate) fn push_in(&self, item: T, term: Option<(u64, u64)>) {
        self.put(item, term, |_, _| Put::Queued);
    }

    /// [`push`](Self::push) an `item` read from the log in `term` as not delivered, unless this
    /// queue has it, or a later checkpoint, in that term already. A queue that is not gated has
    /// one term: `term` says nothing there.
    pub(crate) fn push_owed(&self, item: T, term: Term) -> Put {
        self.put(item, self.of_term(term), |st, (mark, term)| {
            mark.map_or(Put::Queued, |m| st.has(&m, term))
        })
    }

    /// Whether `mark`, queued in `term`, still waits to be delivered.
    pub(crate) fn holds(&self, mark: &Mark, term: Term) -> bool {
        let term = self.of_term(term);
        let st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight
            .as_ref()
            .is_some_and(|f| f.term == term && f.mark.as_ref() == Some(mark))
            || st
                .queue
                .iter()
                .any(|q| q.term == term && q.item.mark().as_ref() == Some(mark))
    }

    /// Whether the items of `term` can still be delivered. A queue that is not gated has one term.
    fn serves(&self, term: Term) -> bool {
        self.shared
            .gate
            .get()
            .is_none_or(|g| g.term() == Some(term))
    }

    /// The term the items of this queue are marked with when `term` is served.
    fn of_term(&self, term: Term) -> Option<Term> {
        self.shared.gate.get().map(|_| term)
    }

    /// Queue `item` of `term` when `has`, asked under the queue's lock, says that it is not
    /// here; what it said.
    fn put(
        &self,
        item: T,
        term: Option<(u64, u64)>,
        has: impl FnOnce(&State<T>, (Option<Mark>, Option<Term>)) -> Put,
    ) -> Put {
        let Ok(mut st) = self.shared.state.lock() else {
            return Put::Held;
        };
        let found = has(&st, (item.mark(), term));
        if found != Put::Queued {
            return found;
        }
        let mut dropped = None;
        if st.queue.len() >= self.shared.limits.capacity {
            // The oldest item not kept that a later item of its group covers: walk from the
            // newest, the pushed item first, noting the groups seen.
            let mut seen = std::collections::HashSet::from([item.group()]);
            let mut oldest = None;
            for (i, q) in st.queue.iter().enumerate().rev() {
                if q.item.keep() {
                    continue;
                }
                let group = q.item.group();
                if seen.contains(&group) {
                    oldest = Some(i);
                } else {
                    seen.insert(group);
                }
            }
            if let Some(old) = oldest.and_then(|i| st.queue.remove(i)) {
                self.shared
                    .role
                    .dropped(&self.shared.metrics, self.shared.own.as_deref());
                tracing::error!(
                    dropped = %old.item.log_id(),
                    capacity = self.shared.limits.capacity,
                    "{} queue full: dropped the oldest undelivered item",
                    self.shared.role.section()
                );
                dropped = Some(old.item);
            }
        }
        st.place(Queued {
            item,
            since: Instant::now(),
            since_wall: SystemTime::now(),
            term,
        });
        self.shared.gauges(&st);
        drop(st);
        self.shared.wake.notify_all();
        if let Some(old) = dropped {
            self.shared.settled(&old, Settled::Dropped);
        }
        Put::Queued
    }

    /// Items of `term` that go before everything queued, oldest first (what a new term owes,
    /// as [`Settle::begin_term`] puts them), but for those it has already in that term. Never
    /// dropped for room: each is kept (anchors) or the newest of its chain at the time it was
    /// owed.
    pub(crate) fn push_front_in(&self, items: Vec<T>, term: Option<(u64, u64)>) {
        if items.is_empty() {
            return;
        }
        let Ok(mut st) = self.shared.state.lock() else {
            return;
        };
        st.put_front(items, term);
        self.shared.gauges(&st);
        drop(st);
        self.shared.wake.notify_all();
    }

    /// How the queue is keeping up now.
    pub fn status(&self) -> SinkStatus {
        self.status_at(Instant::now())
    }

    fn status_at(&self, now: Instant) -> SinkStatus {
        let st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let limits = self.shared.limits;
        let lag = Shared::<T>::oldest(&st)
            .map_or(Duration::ZERO, |(t, _)| now.saturating_duration_since(t));
        let failing_for = st.failing_since.map(|t| now.saturating_duration_since(t));
        let full = st.queue.len() >= limits.capacity;
        let degraded =
            full || lag > limits.max_lag || failing_for.is_some_and(|f| f > limits.max_lag);
        SinkStatus {
            queued: st.queue.len(),
            capacity: limits.capacity,
            lag,
            failing_for,
            last_error: st.last_error.clone(),
            degraded,
        }
    }

    /// Items delivered since start.
    pub fn delivered(&self) -> u64 {
        self.shared.delivered.load(Ordering::Relaxed)
    }

    /// Record a failure outside a delivery (a thread that cannot be started), as a failed
    /// delivery would: [`SinkStatus::last_error`], and degraded once it lasts.
    pub(crate) fn note_failure(&self, e: String) {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.failing_since.get_or_insert_with(Instant::now);
        st.last_error = Some(e);
    }
}

/// A running queue: its items plus the delivery thread. Dropping it stops the thread without
/// waiting; [`shutdown`](Self::shutdown) gives queued items a grace period first.
#[derive(Debug)]
pub struct Queue<T> {
    handle: QueueHandle<T>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The kind of background work the delivery thread runs as ([`QueueOwner::job`]).
    job: Option<attenuo_audit::BackgroundJob>,
    /// The tenant it delivers for ([`QueueOwner::tenant`]).
    tenant: Option<String>,
}

/// Wait for `thread` to end until `until`; true when it ended (and was joined). A thread
/// still busy then is left to end on its own: a request in flight ends by its own timeout.
pub(crate) fn join_by(thread: std::thread::JoinHandle<()>, until: Instant) -> bool {
    loop {
        if thread.is_finished() {
            let _ = thread.join();
            return true;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        std::thread::park_timeout(left.min(Duration::from_millis(5)));
    }
}

/// `now` plus `d`, or a time far ahead when that cannot be told (a setting too large for
/// the clock): never a panic.
pub(crate) fn instant_after(now: Instant, d: Duration) -> Instant {
    now.checked_add(d)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 86_400)))
        .unwrap_or(now)
}

impl<T: QueueItem> Queue<T> {
    /// Start delivering with `deliver`.
    ///
    /// # Errors
    ///
    /// As [`start_with`](Self::start_with).
    pub fn start(
        deliver: Box<dyn Deliver<T>>,
        limits: SinkLimits,
        role: QueueRole,
        metrics: Arc<Metrics>,
    ) -> anyhow::Result<Self> {
        Self::start_with(deliver, limits, role, metrics, None)
    }

    /// [`start`](Self::start), telling `settle` what became of each item.
    ///
    /// # Errors
    ///
    /// When the delivery thread cannot be spawned.
    pub fn start_with(
        deliver: Box<dyn Deliver<T>>,
        limits: SinkLimits,
        role: QueueRole,
        metrics: Arc<Metrics>,
        settle: Option<Box<dyn Settle<T>>>,
    ) -> anyhow::Result<Self> {
        Self::start_owned(
            deliver,
            limits,
            role,
            metrics,
            settle,
            QueueOwner::default(),
        )
    }

    /// [`start_with`](Self::start_with) for the queue of `owner` ([`QueueOwner`]): its
    /// counters, and its delivery thread run as `owner.job` (a tenant's notifier), so that
    /// what the settle hook writes takes that kind's store connection, never a request's.
    ///
    /// # Errors
    ///
    /// When the delivery thread cannot be spawned.
    pub fn start_owned(
        deliver: Box<dyn Deliver<T>>,
        limits: SinkLimits,
        role: QueueRole,
        metrics: Arc<Metrics>,
        settle: Option<Box<dyn Settle<T>>>,
        owner: QueueOwner,
    ) -> anyhow::Result<Self> {
        let q = Self::unstarted(limits, role, metrics, settle, owner);
        q.start_thread(deliver, None)?;
        Ok(q)
    }

    /// A queue that takes items and delivers none until [`start_thread`](Self::start_thread)
    /// succeeds: the lane of a tenant's chain holds its items in its own queue while its
    /// thread cannot be started.
    pub(crate) fn unstarted(
        limits: SinkLimits,
        role: QueueRole,
        metrics: Arc<Metrics>,
        settle: Option<Box<dyn Settle<T>>>,
        owner: QueueOwner,
    ) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            limits,
            role,
            metrics,
            own: owner.counters,
            quiet: owner.quiet,
            settle,
            delivered: AtomicU64::new(0),
            gate: std::sync::OnceLock::new(),
        });
        Self {
            handle: QueueHandle { shared },
            thread: Mutex::new(None),
            job: owner.job,
            tenant: owner.tenant,
        }
    }

    /// Start the delivery thread, delivering with `deliver`. Does nothing when it runs, or
    /// when it ended after a stop; one that ended on its own (a panic) is started again, and
    /// the item it had in flight is lost. The thread delivers on `on`, or on a runtime of its
    /// own.
    ///
    /// # Errors
    ///
    /// When the thread cannot be spawned; the queue keeps its items.
    fn start_thread(
        &self,
        deliver: Box<dyn Deliver<T>>,
        on: Option<Arc<LanesRuntime>>,
    ) -> anyhow::Result<()> {
        let mut slot = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = slot.as_ref() {
            let mut st = self
                .handle
                .shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !t.is_finished() || st.stop_at.is_some() {
                return Ok(());
            }
            st.in_flight = None;
            // A gated thread enters its term again, and asks again what goes first.
            st.term = None;
            tracing::warn!(
                "{} the delivery thread ended on its own: started again",
                self.handle.shared.role.section()
            );
        }
        let worker = self.handle.shared.clone();
        let running = Running {
            shared: worker.clone(),
            tenant: self.tenant.clone(),
        };
        let job = self.job;
        let span = tenant_span(self.tenant.as_deref());
        // The thread logs where the thread that starts it does (the process's subscriber).
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        self.handle
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .running = true;
        // A thread that cannot be spawned drops `running` with the rest of the closure.
        let thread = std::thread::Builder::new()
            .name(self.handle.shared.role.thread_name().into())
            // The server's own thread: once gated, each delivery and what it settles in a
            // store runs in the term its item was queued in (`crate::cluster::Workers`).
            .spawn(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    // Outlives the span: what it logs names the tenant itself.
                    let _running = running;
                    let _span = span.entered();
                    match job {
                        Some(job) => job.run(|| run(worker, deliver, on)),
                        None => run(worker, deliver, on),
                    }
                });
            })?;
        *slot = Some(thread);
        Ok(())
    }

    /// Whether the delivery thread was started.
    pub(crate) fn started(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// A producer end of this queue.
    pub fn handle(&self) -> QueueHandle<T> {
        self.handle.clone()
    }

    /// Deliver only in the terms `gate` admits (ADR-0037 section 2; plan PR 7b-2b): while the
    /// node does not serve, nothing is delivered; at each new term the items queued in an
    /// earlier one are dropped and the hook rebuilds what is owed ([`Settle::begin_term`]);
    /// each delivery, and what it settles, runs under [`crate::cluster::Scope::Term`] of its
    /// term, and none is tried once that term is not served. Without a gate (tests) the queue
    /// delivers as it always did. The first call wins.
    pub fn gate(&self, gate: crate::cluster::Workers) {
        let _ = self.handle.shared.gate.set(gate);
        self.handle.shared.wake.notify_all();
    }

    /// How the queue is keeping up now.
    pub fn status(&self) -> SinkStatus {
        self.handle.status()
    }

    /// Stop after delivering what is queued, giving up at `grace`, and return by then. Blocks
    /// (call it from a blocking context). A request still in flight at `grace` is not waited
    /// for: the thread ends on its own when the request's timeout ends it.
    pub fn shutdown(&self, grace: Duration) {
        self.shutdown_by(instant_after(Instant::now(), grace));
    }

    /// [`shutdown`](Self::shutdown) by `until`.
    pub(crate) fn shutdown_by(&self, until: Instant) {
        self.stop(until);
        let thread = self.thread.lock().ok().and_then(|mut t| t.take());
        if let Some(t) = thread {
            if !join_by(t, until) {
                tracing::warn!(
                    "{} a delivery is still in flight or waits for its turn at the end of the shutdown's grace: not \
                     waited for (it ends by its own timeout)",
                    self.handle.shared.role.section()
                );
            }
        }
    }

    /// Stop at once, waiting for nothing: what the queue holds is not delivered, and an item
    /// in flight ends by its own timeout. The thread ends on its own.
    pub fn stop_now(&self) {
        self.stop(Instant::now());
    }

    /// Whether the delivery thread was started and has ended.
    fn ended(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
    }

    /// Tests: whether the delivery thread has ended.
    #[cfg(test)]
    pub(crate) fn thread_ended(&self) -> bool {
        self.thread
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }

    /// Begin a stop at `at`: deliver what is queued until then, then end. Waits for nothing.
    pub(crate) fn stop_at(&self, at: Instant) {
        self.stop(at);
    }

    /// Call off a stop whose time has not come, while the thread runs: `true` when it goes on
    /// as before. A stop at once ([`stop_now`](Self::stop_now)) or one already past is kept.
    fn resume(&self) -> bool {
        let slot = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if !slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return false;
        }
        let mut st = self
            .handle
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match st.stop_at {
            Some(t) if t > Instant::now() && st.running => {
                st.stop_at = None;
                st.retired = false;
                true
            }
            _ => false,
        }
    }

    fn stop(&self, at: Instant) {
        if let Ok(mut st) = self.handle.shared.state.lock() {
            st.stop_at = Some(st.stop_at.map_or(at, |s| s.min(at)));
        }
        self.handle.shared.wake.notify_all();
    }
}

impl Queue<Shipped> {
    /// The lane's tenant is no longer served: deliver what is queued until `at`, or until the
    /// term served now is over, then end. What it holds then, or now when it has no thread, is
    /// dropped and counted ([`Shared::drop_left`]).
    fn retire(&self, at: Instant) {
        let shared = &self.handle.shared;
        let term = shared.gate.get().and_then(crate::cluster::Workers::term);
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.stop_at = Some(st.stop_at.map_or(at, |s| s.min(at)));
        st.retired = true;
        st.retired_in = term;
        shared.drop_left(&mut st, self.tenant.as_deref());
        drop(st);
        shared.wake.notify_all();
    }
}

impl<T> Drop for Queue<T> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.handle.shared.state.lock() {
            let now = Instant::now();
            st.stop_at = Some(st.stop_at.map_or(now, |s| s.min(now)));
        }
        self.handle.shared.wake.notify_all();
    }
}

/// The queue end the log's hook pushes into. Cheap to clone.
#[derive(Debug, Clone)]
pub struct SinkHandle {
    queue: QueueHandle<Shipped>,
    lanes: Arc<Lanes>,
    public_url: Option<String>,
    delivered_through: Arc<AtomicU64>,
    tenants_delivered: Arc<TenantsDelivered>,
    anchors: Arc<AnchorTracking>,
}

/// Makes a deliverer for one lane of the sink. The lanes of a webhook or S3 sink share one
/// HTTP client ([`LanesClient`]).
type MakeDeliver = Arc<dyn Fn() -> anyhow::Result<Box<dyn Deliver>> + Send + Sync>;

/// Most deliveries the lanes have in flight at once. A lane has one at a time, so one chain
/// takes one place at most. It gives the place back when the delivery failed, or was made and
/// recorded; a request ends at the sink's timeout at the latest.
const LANE_PLACES: usize = 256;

/// Most connections the lanes' client opens at once, and most it keeps for a later request.
/// The places alone do not bound the open ones: a request takes a connection that comes free
/// before its own is open, and its own is opened to the end, and kept if there is room. So
/// the lanes have at most about [`LANE_PLACES`] and twice this number of connections open.
const LANE_CONNECTS: usize = 64;

/// What every lane delivers on: one runtime, made when the first lane needs it, and the places
/// of their deliveries. The connections of the client the lanes share are kept on the runtime,
/// so a lane costs a thread and a connection while it delivers, and no runtime of its own
/// (four open files each). The default chain's queue has its own runtime and client and needs
/// no place: the lanes cannot hold it up.
struct LanesRuntime {
    rt: Mutex<Option<tokio::runtime::Runtime>>,
    places: tokio::sync::Semaphore,
}

impl Default for LanesRuntime {
    fn default() -> Self {
        Self {
            rt: Mutex::new(None),
            places: tokio::sync::Semaphore::new(LANE_PLACES),
        }
    }
}

impl LanesRuntime {
    /// # Errors
    ///
    /// When the runtime cannot be built; the next call tries again. When the system refuses
    /// its thread Tokio panics instead: that ends the lane's thread, which is started again
    /// as after any panic, with its items ([`Lanes::try_start`]).
    fn handle(&self) -> std::io::Result<tokio::runtime::Handle> {
        let mut slot = self.rt.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rt) = slot.as_ref() {
            return Ok(rt.handle().clone());
        }
        // One worker thread: it waits for the sockets and moves the bytes. Each delivery runs
        // on its lane's thread. The other threads look up the receiver's name, one for each
        // delivery that opens a connection, and end ten seconds after their last lookup.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(LANE_PLACES)
            .thread_name("attenuo-lanes")
            .enable_all()
            .build()?;
        Ok(slot.insert(rt).handle().clone())
    }

    /// Wait for a place, in the order the lanes asked. `None` once `over` says that the
    /// delivery is not to be made any more, which is asked once the place is there, and until
    /// then every [`GATE_POLL`] and at `stop_at`.
    async fn place(
        &self,
        stop_at: impl Fn() -> Option<Instant>,
        over: impl Fn() -> bool,
    ) -> Option<tokio::sync::SemaphorePermit<'_>> {
        // One wait, polled again: a new one would go to the end of the line.
        let mut wait = std::pin::pin!(self.places.acquire());
        loop {
            let left = stop_at().map(|t| t.saturating_duration_since(Instant::now()));
            let look = left.map_or(GATE_POLL, |d| d.min(GATE_POLL));
            let got = tokio::time::timeout(look, &mut wait).await;
            if over() {
                return None;
            }
            // The places are never closed.
            if let Ok(place) = got {
                return place.ok();
            }
        }
    }
}

impl Drop for LanesRuntime {
    /// Waits for nothing: the last holder may be a thread of an async runtime, which must not
    /// block.
    fn drop(&mut self) {
        let slot = self.rt.get_mut().unwrap_or_else(|e| e.into_inner());
        if let Some(rt) = slot.take() {
            rt.shutdown_background();
        }
    }
}

/// The HTTP client the lanes share, made at the first delivery of a lane.
struct LanesClient {
    timeout: Duration,
    roots: Vec<reqwest::Certificate>,
    built: Mutex<Option<reqwest::Client>>,
}

impl LanesClient {
    fn new(timeout: Duration, roots: &[reqwest::Certificate]) -> Self {
        Self {
            timeout,
            roots: roots.to_vec(),
            built: Mutex::new(None),
        }
    }

    /// # Errors
    ///
    /// When the client cannot be built; the next call tries again.
    fn get(&self) -> reqwest::Result<reqwest::Client> {
        let mut slot = self.built.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let c = client_builder(self.timeout, &self.roots)
            .pool_max_idle_per_host(LANE_CONNECTS)
            .connector_layer(tower::limit::ConcurrencyLimitLayer::new(LANE_CONNECTS))
            // A connect whose request went on without it has no other end.
            .connect_timeout(self.timeout)
            .build()?;
        Ok(slot.insert(c).clone())
    }
}

/// How long a lane whose tenant is no longer served goes on delivering what it holds
/// ([`CheckpointSink::retire_lane`]).
const RETIRE_GRACE: Duration = Duration::from_secs(60);

/// A deliverer made on first use, on the lane's own thread: making one (an HTTP client, a
/// file checked) never runs on the thread that pushes. One that cannot be made is a failed
/// delivery, retried with the queue's backoff.
struct LazyDeliver {
    make: MakeDeliver,
    built: std::sync::OnceLock<Box<dyn Deliver>>,
}

#[async_trait]
impl Deliver for LazyDeliver {
    async fn deliver(&self, item: &Shipped) -> Result<(), String> {
        let d = match self.built.get() {
            Some(d) => d,
            None => {
                let d =
                    (self.make)().map_err(|e| format!("cannot start the sink's client: {e:#}"))?;
                self.built.get_or_init(|| d)
            }
        };
        d.deliver(item).await
    }
}

/// The anchors that the log of a tenant's chain does not know as delivered, oldest first, or why
/// they could not be read.
type AnchorsOwed = Result<Vec<Anchor>, String>;

/// Reads the [`AnchorsOwed`] of each tenant's chain it is given, in that order
/// ([`CheckpointSink::on_lane_start`]).
type LaneOwed = Box<dyn Fn(&[String]) -> Vec<AnchorsOwed> + Send + Sync>;

/// Most chains one read of [`LaneReads`] asks for: as many as the store reads in one snapshot.
const LANES_PER_READ: usize = 256;

/// The reads the lanes make before they deliver. On Postgres a chain with an unshipped anchor is
/// read over the one connection of the deliveries' records, where a call that waits too long is
/// refused, and the others over the connections that requests use. At a new term every lane
/// reads at once. So one lane reads at a time, for the others that wait as well: lanes do not
/// compete with each other for a connection, and a thousand of them need a few reads.
#[derive(Default)]
struct LaneReads {
    /// Set once ([`CheckpointSink::on_lane_start`]).
    read: std::sync::OnceLock<LaneOwed>,
    line: Mutex<ReadLine>,
    /// A read ended: its answers are there, and the next lane may read.
    ended: Condvar,
}

/// The lanes whose chains wait to be read, oldest first, and whether a lane reads now.
#[derive(Default)]
struct ReadLine {
    waiting: Vec<ReadWait>,
    reading: bool,
}

/// One lane that waits, the term it reads in and where its answer is put.
struct ReadWait {
    tenant: String,
    term: Option<Term>,
    answer: Arc<std::sync::OnceLock<AnchorsOwed>>,
}

/// One read, for the lanes in it. However it ends, each gets an answer and the next may begin.
struct ReadTurn<'a> {
    reads: &'a LaneReads,
    lanes: Vec<ReadWait>,
}

impl Drop for ReadTurn<'_> {
    fn drop(&mut self) {
        for lane in &self.lanes {
            // Has no effect on a lane that was answered.
            let _ = lane.answer.set(Err("the read ended early".into()));
        }
        self.reads.lock().reading = false;
        self.reads.ended.notify_all();
    }
}

impl LaneReads {
    fn lock(&self) -> std::sync::MutexGuard<'_, ReadLine> {
        self.line.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What `tenant`'s chain is owed, read in `term` by this thread or by another lane's. It
    /// waits as long as it takes, but not once `over` says so while another lane reads. Called
    /// under the scope of `term`, which one read is for.
    fn of(&self, tenant: &str, term: Option<Term>, over: &dyn Fn() -> bool) -> AnchorsOwed {
        let Some(read) = self.read.get() else {
            return Ok(Vec::new());
        };
        let answer = Arc::new(std::sync::OnceLock::new());
        let mine = |w: &ReadWait| Arc::ptr_eq(&w.answer, &answer);
        let mut line = self.lock();
        line.waiting.push(ReadWait {
            tenant: tenant.to_owned(),
            term,
            answer: answer.clone(),
        });
        loop {
            if let Some(answer) = answer.get() {
                return answer.clone();
            }
            if !line.reading {
                line.reading = true;
                // Its own chain, and the others that have waited longest.
                let mut others = LANES_PER_READ - 1;
                let lanes = line.waiting.extract_if(.., |w| {
                    let other = w.term == term && others > 0;
                    let take = mine(w) || other;
                    others -= usize::from(take && !mine(w));
                    take
                });
                let turn = ReadTurn {
                    lanes: lanes.collect(),
                    reads: self,
                };
                drop(line);
                let of: Vec<String> = turn.lanes.iter().map(|w| w.tenant.clone()).collect();
                for (lane, owed) in turn.lanes.iter().zip(read(&of)) {
                    let _ = lane.answer.set(owed);
                }
                drop(turn);
                line = self.lock();
                continue;
            }
            line = self
                .ended
                .wait_timeout(line, GATE_POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            if answer.get().is_none() && over() {
                line.waiting.retain(|w| !mine(w));
                return Err("the wait for the read was given up".into());
            }
        }
    }
}

/// The hook of a tenant chain's lane: its thread reads from the log the anchors that no
/// delivery is known of before it delivers anything, when it starts and in each new term. So a
/// checkpoint that the chain's signer queued first does not go before them.
struct LaneStart {
    tenant: String,
    public_url: Option<String>,
    anchors: Arc<AnchorTracking>,
    reads: Arc<LaneReads>,
}

impl std::fmt::Debug for LaneStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneStart")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl Settle<Shipped> for LaneStart {
    fn settled(&self, _item: &Shipped, _how: Settled) {}

    fn first(&self, term: Option<Term>, over: &dyn Fn() -> bool) -> Result<Vec<Shipped>, String> {
        let mut anchors = self.reads.of(&self.tenant, term, over)?;
        // Those this process delivered are not sent again: their record is still to be written.
        // The others are not marked as pending: until one is delivered the lane holds it, and
        // tells a second push of it by that.
        let sets = self.anchors.lock();
        anchors.retain(|a| !sets.delivered.contains(&anchor_key(a)));
        Ok(anchors
            .iter()
            .map(|a| Shipped::Anchor(ShippedAnchor::new(a, self.public_url.clone())))
            .collect())
    }
}

/// One tenant chain's lane: its queue, and when its thread may be tried again while it
/// cannot be started.
struct Lane {
    queue: Queue<Shipped>,
    tries: u32,
    next_try: Instant,
    /// Items the lane had delivered when its thread was last started: a thread that ends on
    /// its own having delivered none since is started again only after a growing wait.
    delivered_at_start: u64,
}

/// The lanes, and the lanes of tenants no longer served that still deliver what they hold.
#[derive(Default)]
struct LaneSet {
    lanes: std::collections::BTreeMap<String, Lane>,
    retired: Vec<Queue<Shipped>>,
}

/// The lanes of the tenants' chains (ADR-0039 section 7): each tenant chain's checkpoints and
/// anchors go through a queue and a delivery thread of their own, so a receiver that keeps
/// refusing one chain's items holds up that chain only, never the default chain or another
/// tenant's. A tenant chain's items never go to the default chain's queue. A lane starts at
/// the first item of its chain, with the sink's limits, and its depth is not in the sink's
/// depth gauge. While its thread cannot be started, or after it ended on its own (a panic), its
/// items wait in its own queue, and the start is tried again with the sink's backoff at the
/// next push of its chain or the next retry of the lanes ([`CheckpointSink::retry_lanes`]),
/// never by a status read.
///
/// A prune's anchor is never dropped from a lane (ADR-0015), so a lane can hold more than its
/// capacity only in anchors. What bounds them: a prune of the chain needs a checkpoint at or
/// past its boundary known to be delivered, and the anchor of the last prune delivered. So while
/// its lane cannot deliver, at most one more prune of the chain passes, and one anchor is made.
struct Lanes {
    make: MakeDeliver,
    /// What their threads deliver on.
    runtime: Arc<LanesRuntime>,
    limits: SinkLimits,
    public_url: Option<String>,
    metrics: Arc<Metrics>,
    delivered_through: Arc<AtomicU64>,
    tenants_delivered: Arc<TenantsDelivered>,
    anchors: Arc<AnchorTracking>,
    on_delivered: Arc<DeliveredHook>,
    /// The reads of what the log owes the sink of the lanes' chains.
    reads: Arc<LaneReads>,
    /// The sink's gate, once set: each lane started after it is gated too.
    gate: std::sync::OnceLock<crate::cluster::Workers>,
    /// The lanes, by tenant.
    tenants: Mutex<LaneSet>,
}

impl std::fmt::Debug for Lanes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lanes")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Lanes {
    fn lock(&self) -> std::sync::MutexGuard<'_, LaneSet> {
        let mut set = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        set.retired.retain(|q| !q.ended());
        set
    }

    /// Queue `item` of `tenant`'s chain in its lane, making the lane first if need be. Never
    /// blocks on the network or on disk: the lane's deliverer is made on its own thread.
    fn push(&self, tenant: &str, item: Shipped) {
        let mut set = self.lock();
        let lane = self.lane(&mut set, tenant);
        lane.queue.handle.push(item);
        self.try_start(tenant, lane);
    }

    /// [`push`](Self::push) of an item read from the log as not delivered
    /// (`QueueHandle::push_owed`).
    fn push_read(&self, tenant: &str, item: Shipped, term: Term) -> Put {
        let mut set = self.lock();
        let lane = self.lane(&mut set, tenant);
        let put = lane.queue.handle.push_owed(item, term);
        self.try_start(tenant, lane);
        put
    }

    /// [`QueueHandle::holds`] of the lane of `tenant`.
    fn holds(&self, tenant: &str, mark: &Mark, term: Term) -> bool {
        self.lock()
            .lanes
            .get(tenant)
            .is_some_and(|l| l.queue.handle.holds(mark, term))
    }

    /// What a new term owes on `tenant`'s chain, oldest first: before everything its lane
    /// holds, as the default chain's queue puts its own.
    fn push_owed(&self, tenant: &str, items: Vec<Shipped>, term: Term) {
        let mut set = self.lock();
        let lane = self.lane(&mut set, tenant);
        lane.queue.handle.push_front_in(items, Some(term));
        self.try_start(tenant, lane);
    }

    /// The lane of `tenant`, made (not started) when it has none, gated when the sink is. A
    /// lane of the tenant retired within [`RETIRE_GRACE`] whose thread still runs is taken
    /// back rather than a second lane made, so one thread delivers a chain at a time.
    fn lane<'a>(&self, set: &'a mut LaneSet, tenant: &str) -> &'a mut Lane {
        if !set.lanes.contains_key(tenant) {
            let back = set
                .retired
                .iter()
                .position(|q| q.tenant.as_deref() == Some(tenant) && q.resume());
            if let Some(i) = back {
                let queue = set.retired.swap_remove(i);
                let delivered_at_start = queue.handle.delivered();
                tracing::info!(
                    tenant,
                    "[audit.sink] the tenant is served again: its lane goes on"
                );
                set.lanes.insert(
                    tenant.to_owned(),
                    Lane {
                        queue,
                        tries: 0,
                        next_try: Instant::now(),
                        delivered_at_start,
                    },
                );
            }
        }
        set.lanes.entry(tenant.to_owned()).or_insert_with(|| {
            let queue = Queue::unstarted(
                self.limits,
                QueueRole::Checkpoints,
                self.metrics.clone(),
                Some(Box::new(LaneStart {
                    tenant: tenant.to_owned(),
                    public_url: self.public_url.clone(),
                    anchors: self.anchors.clone(),
                    reads: self.reads.clone(),
                })),
                QueueOwner {
                    quiet: true,
                    tenant: Some(tenant.to_owned()),
                    ..QueueOwner::default()
                },
            );
            if let Some(g) = self.gate.get() {
                queue.gate(g.clone());
            }
            Lane {
                queue,
                tries: 0,
                next_try: Instant::now(),
                delivered_at_start: 0,
            }
        })
    }

    /// Start the lane's thread unless it runs, or its last try was too recent. Called with
    /// the lanes locked; spawning a thread is all it does. A thread that ended on its own (a
    /// panic) is started again at once the first time, and after the sink's backoff, growing,
    /// each next time it ends having delivered nothing since its start.
    fn try_start(&self, tenant: &str, lane: &mut Lane) {
        let started = lane.queue.started();
        let runs = started && !lane.queue.ended();
        let now = Instant::now();
        if runs || now < lane.next_try {
            return;
        }
        // Ended on its own: a lane being stopped is not in the set.
        let died = started;
        if died && lane.queue.handle.delivered() > lane.delivered_at_start {
            lane.tries = 0;
        }
        let deliver = Box::new(Tracked {
            inner: Box::new(LazyDeliver {
                make: self.make.clone(),
                built: std::sync::OnceLock::new(),
            }),
            delivered_through: self.delivered_through.clone(),
            tenants_delivered: self.tenants_delivered.clone(),
            anchors: self.anchors.clone(),
            on_delivered: self.on_delivered.clone(),
        });
        match lane.queue.start_thread(deliver, Some(self.runtime.clone())) {
            Ok(()) => {
                lane.delivered_at_start = lane.queue.handle.delivered();
                if died {
                    let wait = self.limits.backoff.ceiling(lane.tries);
                    lane.tries = lane.tries.saturating_add(1);
                    lane.next_try = instant_after(now, wait);
                    tracing::warn!(
                        tenant,
                        next_restart_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "[audit.sink] the lane of a tenant's chain ended on its own: started again"
                    );
                } else {
                    lane.tries = 0;
                    tracing::info!(
                        tenant,
                        "[audit.sink] a lane of its own for a tenant's chain"
                    );
                }
            }
            Err(e) => {
                let wait = self.limits.backoff.ceiling(lane.tries);
                lane.tries = lane.tries.saturating_add(1);
                lane.next_try = instant_after(Instant::now(), wait);
                lane.queue
                    .handle
                    .note_failure(format!("the lane's thread cannot be started: {e}"));
                tracing::error!(
                    tenant,
                    error = %e,
                    retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "[audit.sink] cannot start the lane of a tenant's chain; its items wait in \
                     its own queue"
                );
            }
        }
    }

    /// Gate every lane, running and to come ([`Queue::gate`]). The first call wins.
    fn gate(&self, gate: &crate::cluster::Workers) {
        let set = self.lock();
        if self.gate.set(gate.clone()).is_ok() {
            for lane in set.lanes.values() {
                lane.queue.gate(gate.clone());
            }
        }
    }

    /// Items the lanes delivered since start.
    fn delivered(&self) -> u64 {
        let set = self.lock();
        set.lanes
            .values()
            .map(|l| l.queue.handle.delivered())
            .chain(set.retired.iter().map(|q| q.handle.delivered()))
            .sum()
    }

    /// The tenants whose lanes are degraded ([`SinkStatus::degraded`]), by name. Starts
    /// nothing.
    fn degraded(&self) -> Vec<String> {
        self.lock()
            .lanes
            .iter()
            .filter(|(_, lane)| lane.queue.status().degraded)
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Try again to start each lane whose thread does not run and whose wait is over.
    fn retry(&self) {
        let mut set = self.lock();
        for (name, lane) in &mut set.lanes {
            self.try_start(name, lane);
        }
    }

    /// [`retire`](Self::retire) the lane of every tenant `served` does not name.
    fn retire_except(&self, served: impl Fn(&str) -> bool) {
        let names: Vec<String> = self
            .lock()
            .lanes
            .keys()
            .filter(|n| !served(n))
            .cloned()
            .collect();
        for n in names {
            self.retire(&n);
        }
    }

    /// The tenant is no longer served: its lane leaves the set, delivers what it holds for
    /// at most [`RETIRE_GRACE`] and ends; what is left then is dropped and counted
    /// ([`Queue::retire`]). A later item of its chain starts a new lane.
    fn retire(&self, tenant: &str) {
        let mut set = self.lock();
        if let Some(lane) = set.lanes.remove(tenant) {
            lane.queue
                .retire(instant_after(Instant::now(), RETIRE_GRACE));
            if lane.queue.started() && !lane.queue.ended() {
                set.retired.push(lane.queue);
            }
            tracing::info!(
                tenant,
                "[audit.sink] the lane of a tenant no longer served stops"
            );
        }
    }

    /// Stop every lane at `at` after delivering what it can, and wait for their threads
    /// until then, outside the lock, so a push meanwhile never waits on a delivery.
    fn shutdown_by(&self, at: Instant) {
        let threads: Vec<_> = {
            let set = self.lock();
            set.lanes
                .values()
                .map(|l| &l.queue)
                .chain(set.retired.iter())
                .filter_map(|q| {
                    q.stop(at);
                    q.thread.lock().ok().and_then(|mut t| t.take())
                })
                .collect()
        };
        let mut lanes = 0_usize;
        for t in threads {
            if !join_by(t, at) {
                lanes += 1;
            }
        }
        if lanes > 0 {
            tracing::warn!(
                lanes,
                "[audit.sink] lanes had not ended at the end of the shutdown's grace: not waited \
                 for (a delivery in flight ends by its own timeout)"
            );
        }
    }

    /// Tests: the tenants whose lanes run, or wait to.
    #[cfg(test)]
    fn running(&self) -> Vec<String> {
        self.lock().lanes.keys().cloned().collect()
    }

    /// Tests: what `tenant`'s lane holds, in order.
    #[cfg(test)]
    fn queued(&self, tenant: &str) -> Vec<String> {
        let set = self.lock();
        let Some(lane) = set.lanes.get(tenant) else {
            return Vec::new();
        };
        let st = lane.queue.handle.shared.state.lock().unwrap();
        st.queue.iter().map(|q| q.item.log_id()).collect()
    }

    /// Tests: a lane for `tenant` that is not started, nor tried before `next_try`.
    #[cfg(test)]
    fn idle_lane(&self, tenant: &str, next_try: Instant) {
        let mut set = self.lock();
        self.lane(&mut set, tenant).next_try = next_try;
    }

    /// Tests: the lanes stopped and not yet ended.
    #[cfg(test)]
    fn retired(&self) -> usize {
        self.lock().retired.len()
    }
}

/// The highest checkpoint seq known to be delivered ([`SinkHandle::delivered_through`]) of each
/// tenant chain other than the default (plan PR 5, part 5c): a tenant's prune waits for its own
/// chain's checkpoints.
#[derive(Debug, Default)]
struct TenantsDelivered(Mutex<std::collections::BTreeMap<String, u64>>);

impl TenantsDelivered {
    fn note(&self, tenant: &str, seq: u64) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(tenant.to_string()).or_insert(0);
        *n = (*n).max(seq);
    }

    fn of(&self, tenant: &str) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant)
            .copied()
            .filter(|n| *n > 0)
    }
}

/// Told of each anchor the sink delivered ([`CheckpointSink::on_anchor_delivered`]).
type AnchorDelivered = Box<dyn Fn(&Anchor) + Send + Sync>;

/// What became of the anchors pushed: the ones queued and not yet delivered, the ones this
/// process delivered, and who to tell of a delivery (the audit log, which records
/// `shipped_at`).
#[derive(Default)]
struct AnchorTracking {
    sets: Mutex<AnchorSets>,
    on_delivered: std::sync::OnceLock<AnchorDelivered>,
    /// Runs once in a push that has marked an anchor as pending and not queued it yet.
    #[cfg(test)]
    marked: Mutex<Option<AnchorDelivered>>,
}

/// Anchors by chain (`None` for the default chain) and `through_seq`. An anchor is in at most
/// one set, and moves from `pending` to
/// `delivered` in one step, so a push never finds it in neither while it is on its way: a
/// repeated prune, or the prune's own hook after a repeat queued the anchor first, cannot
/// ship it a second time. `delivered` holds one number per prune of this process's life.
#[derive(Debug, Default)]
struct AnchorSets {
    pending: std::collections::BTreeSet<AnchorKey>,
    delivered: std::collections::BTreeSet<AnchorKey>,
}

/// An anchor's chain (`None` for the default chain) and `through_seq`.
type AnchorKey = (Option<String>, u64);

fn anchor_key(a: &Anchor) -> AnchorKey {
    (a.tenant.clone(), a.through_seq)
}

impl std::fmt::Debug for AnchorTracking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnchorTracking")
            .field("sets", &self.sets)
            .finish_non_exhaustive()
    }
}

impl AnchorTracking {
    /// The sets; a poisoned lock is still read rather than answered wrongly.
    ///
    /// A push holds it from where it marks an anchor as pending until the anchor is queued, so
    /// whoever takes the lock finds no anchor marked and not queued yet. Order: this lock,
    /// then that of the lanes, then a queue's. None is held for the network or the disk.
    fn lock(&self) -> std::sync::MutexGuard<'_, AnchorSets> {
        self.sets.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    fn run_marked_hook(&self, a: &Anchor) {
        let hook = self.marked.lock().unwrap().take();
        if let Some(f) = hook {
            f(a);
        }
    }

    fn delivered(&self, a: &Anchor) {
        {
            let mut t = self.lock();
            t.pending.remove(&anchor_key(a));
            t.delivered.insert(anchor_key(a));
        }
        if let Some(f) = self.on_delivered.get() {
            f(a);
        }
    }
}

impl SinkHandle {
    /// Queue `item` in the lane of its chain: the default chain's queue, or the tenant
    /// chain's own ([`Lanes`]).
    fn to_lane(&self, item: Shipped) {
        match item.tenant().map(str::to_owned) {
            Some(t) => self.lanes.push(&t, item),
            None => self.queue.push(item),
        }
    }

    /// Queue `cp` for delivery. Never blocks on the network or on disk.
    pub fn push(&self, cp: &Checkpoint) {
        self.to_lane(Shipped::Checkpoint(ShippedCheckpoint::new(
            cp,
            self.public_url.clone(),
        )));
    }

    /// Queue a prune's anchor for delivery, unless it is queued already or this process
    /// delivered it (an anchor delivered before a restart and not recorded is queued again
    /// at start-up). Never blocks on the network or on disk, and the anchor is never dropped
    /// from a full queue ([`QueueItem::keep`]). True when it was queued now.
    ///
    /// When it returns the anchor is in the queue, or was delivered: a call that finds it
    /// pending waits until the one that marked it has queued it ([`AnchorTracking::lock`]).
    pub fn push_anchor(&self, a: &Anchor) -> bool {
        let mut sets = self.anchors.lock();
        let key = anchor_key(a);
        if sets.delivered.contains(&key) || !sets.pending.insert(key) {
            return false;
        }
        #[cfg(test)]
        self.anchors.run_marked_hook(a);
        self.to_lane(Shipped::Anchor(ShippedAnchor::new(
            a,
            self.public_url.clone(),
        )));
        drop(sets);
        true
    }

    /// Ship `item`, which the log read in `term` does not know as delivered. It is queued
    /// as a push queues it, unless its chain's queue has it in this term already. One
    /// that was delivered in this term is not sent again: the caller has it recorded
    /// ([`record_again`](Self::record_again)). When `term` has ended it takes no room in a
    /// queue: the next one's run reads it again.
    pub(crate) fn push_owed(&self, item: Shipped, term: Term) -> Put {
        if !self.queue.serves(term) {
            return Put::Held;
        }
        // Marked as pending first, so the prune's own hook does not queue it a second time. The
        // sets stay locked until it is queued: that hook returns only then, and the signer
        // hands over the checkpoint of the prune's record after it.
        let _sets = match &item {
            Shipped::Anchor(a) => {
                let key = anchor_key(&a.anchor);
                let mut sets = self.anchors.lock();
                if !sets.delivered.contains(&key) {
                    sets.pending.insert(key);
                }
                #[cfg(test)]
                self.anchors.run_marked_hook(&a.anchor);
                Some(sets)
            }
            Shipped::Checkpoint(_) => None,
        };
        match item.tenant().map(str::to_owned) {
            Some(t) => self.lanes.push_read(&t, item, term),
            None => self.queue.push_owed(item, term),
        }
    }

    /// Run the hooks that record the delivery of `item` once more, on this thread and under the
    /// caller's scope: this term delivered it, and the log does not know.
    pub(crate) fn record_again(&self, item: &Shipped) {
        if let Shipped::Anchor(a) = item {
            self.anchors.delivered(&a.anchor);
        }
        self.lanes.on_delivered.run(item);
    }

    /// Whether the item `mark` of the chain of `tenant` (`None`: the default chain), queued in
    /// `term`, still waits to be delivered.
    pub(crate) fn holds(&self, tenant: Option<&str>, mark: &Mark, term: Term) -> bool {
        match tenant {
            Some(t) => self.lanes.holds(t, mark, term),
            None => self.queue.holds(mark, term),
        }
    }

    /// The anchor through `through_seq` is queued and not yet delivered.
    pub fn anchor_pending(&self, through_seq: u64) -> bool {
        self.anchors.lock().pending.contains(&(None, through_seq))
    }

    /// This process delivered the anchor through `through_seq`. A repeated prune that finds
    /// the delivery not recorded (`shipped_at` is null) records it rather than ship again.
    pub fn anchor_delivered(&self, through_seq: u64) -> bool {
        self.anchors.lock().delivered.contains(&(None, through_seq))
    }

    /// [`anchor_delivered`](Self::anchor_delivered) for the chain of `tenant` (`None`: the
    /// default chain).
    pub fn anchor_delivered_in(&self, tenant: Option<&str>, through_seq: u64) -> bool {
        self.anchors
            .lock()
            .delivered
            .contains(&(tenant.map(str::to_string), through_seq))
    }

    /// The highest checkpoint seq delivered since start, or noted as delivered before it
    /// (`noted_through`); `None` before the first. The prune's "sink
    /// caught up" guard reads it (ADR-0015).
    pub fn delivered_through(&self) -> Option<u64> {
        match self.delivered_through.load(Ordering::Acquire) {
            0 => None,
            n => Some(n),
        }
    }

    /// The store has a note that this sink took the checkpoint at `seq` of the chain of `tenant`
    /// ([`attenuo_audit::ChainOwed::delivered`]): the count goes on from there.
    pub(crate) fn noted_through(&self, tenant: &attenuo_core::TenantId, seq: u64) {
        if tenant.is_default() {
            self.delivered_through.fetch_max(seq, Ordering::AcqRel);
        } else {
            self.tenants_delivered.note(tenant.as_str(), seq);
        }
    }

    /// [`delivered_through`](Self::delivered_through) for the chain of `tenant` (`None`: the
    /// default chain). A tenant's checkpoints never count for the default chain, nor the
    /// default chain's for a tenant.
    pub fn delivered_through_in(&self, tenant: Option<&str>) -> Option<u64> {
        match tenant {
            None => self.delivered_through(),
            Some(t) => self.tenants_delivered.of(t),
        }
    }

    /// How the sink is keeping up now: the default chain's queue, and degraded too when the
    /// lane of a tenant's chain is.
    pub fn status(&self) -> SinkStatus {
        let mut s = self.queue.status();
        s.degraded = s.degraded || !self.lanes.degraded().is_empty();
        s
    }

    #[cfg(test)]
    fn status_at(&self, now: Instant) -> SinkStatus {
        self.queue.status_at(now)
    }

    /// Items delivered since start, in every lane.
    pub fn delivered(&self) -> u64 {
        self.queue.delivered() + self.lanes.delivered()
    }
}

/// A running sink: the queue plus its delivery thread. Dropping it stops the thread without
/// waiting; [`shutdown`](Self::shutdown) gives queued checkpoints a grace period first.
#[derive(Debug)]
pub struct CheckpointSink {
    queue: Queue<Shipped>,
    lanes: Arc<Lanes>,
    public_url: Option<String>,
    kind: SinkKind,
    delivered_through: Arc<AtomicU64>,
    tenants_delivered: Arc<TenantsDelivered>,
    anchors: Arc<AnchorTracking>,
    term: Arc<SinkTerm>,
    on_delivered: Arc<DeliveredHook>,
}

/// Told of each item the sink delivered ([`CheckpointSink::on_delivered`]).
type ItemDelivered = Box<dyn Fn(&Shipped) + Send + Sync>;

/// The hook [`CheckpointSink::on_delivered`] sets, once.
#[derive(Default)]
struct DeliveredHook {
    set: std::sync::OnceLock<ItemDelivered>,
    /// Runs in the place of `set`, for a test of a server that set its own.
    #[cfg(test)]
    instead: std::sync::OnceLock<ItemDelivered>,
}

impl DeliveredHook {
    fn run(&self, item: &Shipped) {
        #[cfg(test)]
        if let Some(f) = self.instead.get() {
            return f(item);
        }
        if let Some(f) = self.set.get() {
            f(item);
        }
    }
}

impl std::fmt::Debug for DeliveredHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveredHook")
            .field("set", &self.set.get().is_some())
            .finish()
    }
}

/// What the sink owes at the start of each term ([`CheckpointSink::on_new_term`]).
type Rebuild = Box<dyn Fn() -> Vec<Shipped> + Send + Sync>;

/// The sink's hook at a new term (a gated sink, [`CheckpointSink::gate`]), on the default
/// chain's queue: the checkpoints and anchors queued in an earlier term are dropped, the
/// anchors no longer count as queued, and what the server says is owed (`on_new_term`) is
/// queued first; what is owed on a tenant's chain goes to that chain's lane, in the new term,
/// and the lane drops what it queued in an earlier one when it enters the term.
struct SinkTerm {
    anchors: Arc<AnchorTracking>,
    lanes: Arc<Lanes>,
    rebuild: std::sync::OnceLock<Rebuild>,
}

impl std::fmt::Debug for SinkTerm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkTerm").finish_non_exhaustive()
    }
}

impl Settle<Shipped> for Arc<SinkTerm> {
    fn settled(&self, _item: &Shipped, _how: Settled) {}

    fn begin_term(&self, term: (u64, u64), clear: &dyn Fn()) -> Vec<Shipped> {
        clear();
        // An anchor dropped above (or by a lane) is queued again by the rebuild, which reads
        // which anchors were not delivered yet; one of the new term still queued may go twice
        // (harmless).
        self.anchors.lock().pending.clear();
        let items = self.rebuild.get().map_or_else(Vec::new, |f| f());
        let owed: Vec<Shipped> = {
            let mut sets = self.anchors.lock();
            items
                .into_iter()
                .filter(|s| match s {
                    // Delivered by this process already (its record may not be written): not
                    // again.
                    Shipped::Anchor(a) => {
                        let key = anchor_key(&a.anchor);
                        !sets.delivered.contains(&key) && sets.pending.insert(key)
                    }
                    Shipped::Checkpoint(_) => true,
                })
                .collect()
        };
        // What a tenant's chain is owed goes before everything its lane holds, in order.
        let mut by_tenant: std::collections::BTreeMap<String, Vec<Shipped>> =
            std::collections::BTreeMap::new();
        let mut default = Vec::new();
        for s in owed {
            match s.tenant().map(str::to_owned) {
                Some(t) => by_tenant.entry(t).or_default().push(s),
                None => default.push(s),
            }
        }
        for (t, items) in by_tenant {
            self.lanes.push_owed(&t, items, term);
        }
        default
    }
}

/// One deliverer that every lane shares ([`CheckpointSink::with_deliver`]).
struct SharedDeliver(Arc<dyn Deliver>);

#[async_trait]
impl Deliver for SharedDeliver {
    async fn deliver(&self, item: &Shipped) -> Result<(), String> {
        self.0.deliver(item).await
    }
}

/// Wraps the configured deliverer to keep the highest checkpoint seq delivered, and to tell
/// of each anchor delivered.
struct Tracked {
    inner: Box<dyn Deliver>,
    delivered_through: Arc<AtomicU64>,
    tenants_delivered: Arc<TenantsDelivered>,
    anchors: Arc<AnchorTracking>,
    on_delivered: Arc<DeliveredHook>,
}

#[async_trait]
impl Deliver for Tracked {
    async fn deliver(&self, item: &Shipped) -> Result<(), String> {
        self.inner.deliver(item).await?;
        match item {
            Shipped::Checkpoint(c) => match c.checkpoint.tenant.as_deref() {
                None => {
                    self.delivered_through
                        .fetch_max(c.checkpoint.seq, Ordering::AcqRel);
                }
                Some(t) => self.tenants_delivered.note(t, c.checkpoint.seq),
            },
            Shipped::Anchor(a) => self.anchors.delivered(&a.anchor),
        }
        self.on_delivered.run(item);
        Ok(())
    }
}

impl CheckpointSink {
    /// Validate `cfg` and start delivering.
    ///
    /// # Errors
    ///
    /// When `cfg` does not validate, when `ca_pem_path` cannot be read or holds no usable CA
    /// certificate, when the webhook or S3 client cannot be built, when an S3 sink
    /// has no access key id or secret access key (in the config or `AWS_ACCESS_KEY_ID` and
    /// `AWS_SECRET_ACCESS_KEY`), when a file sink's path cannot be opened for appending, or as
    /// [`with_deliver`](Self::with_deliver).
    pub fn start(
        cfg: &SinkSection,
        public_url: Option<String>,
        metrics: Arc<Metrics>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        let timeout = Duration::from_secs(cfg.timeout_seconds);
        let roots = sink_roots(cfg)?;
        // The default chain's deliverer is made now. The lanes' are made later, with one HTTP
        // client for all of them, from what was read once here: the token, the credentials and
        // the CA certificates are not read again.
        let client = LanesClient::new(timeout, &roots);
        let (first, make): (Box<dyn Deliver>, MakeDeliver) = match cfg.kind {
            SinkKind::Webhook => {
                let url = cfg.url.clone().unwrap_or_default();
                let bearer = cfg
                    .bearer_token
                    .clone()
                    .or_else(|| std::env::var(SINK_TOKEN_ENV).ok().filter(|t| !t.is_empty()));
                let first = WebhookDeliver::new(url, bearer, timeout, &roots)?;
                let lanes = first.clone();
                (
                    Box::new(first),
                    Arc::new(move || {
                        Ok(Box::new(WebhookDeliver {
                            client: client.get()?,
                            ..lanes.clone()
                        }) as Box<dyn Deliver>)
                    }),
                )
            }
            SinkKind::File => {
                let path = cfg.path.clone().unwrap_or_default();
                (
                    Box::new(FileDeliver::new(path.clone())?),
                    Arc::new(move || {
                        Ok(Box::new(FileDeliver::new(path.clone())?) as Box<dyn Deliver>)
                    }),
                )
            }
            SinkKind::S3 => {
                let first = S3Deliver::from_config(cfg, timeout, &roots)?;
                let lanes = first.clone();
                (
                    Box::new(first),
                    Arc::new(move || {
                        Ok(Box::new(S3Deliver {
                            client: client.get()?,
                            ..lanes.clone()
                        }) as Box<dyn Deliver>)
                    }),
                )
            }
        };
        let mut sink = Self::with_lanes(
            first,
            make,
            SinkLimits::from_config(cfg),
            public_url,
            metrics,
        )?;
        sink.kind = cfg.kind;
        tracing::info!(kind = %cfg.kind, capacity = cfg.queue_capacity, "[audit.sink] shipping checkpoints off the host");
        Ok(sink)
    }

    /// Start with any deliverer (tests), which every lane shares.
    ///
    /// # Errors
    ///
    /// When the delivery thread cannot be spawned.
    pub fn with_deliver(
        deliver: Box<dyn Deliver>,
        limits: SinkLimits,
        public_url: Option<String>,
        metrics: Arc<Metrics>,
    ) -> anyhow::Result<Self> {
        let shared: Arc<dyn Deliver> = Arc::from(deliver);
        Self::with_lanes(
            Box::new(SharedDeliver(shared.clone())),
            Arc::new(move || Ok(Box::new(SharedDeliver(shared.clone())) as Box<dyn Deliver>)),
            limits,
            public_url,
            metrics,
        )
    }

    /// Start with `first` for the default chain's queue, and the deliverers `make` makes for
    /// each tenant chain's lane when it starts ([`Lanes`]).
    fn with_lanes(
        first: Box<dyn Deliver>,
        make: MakeDeliver,
        limits: SinkLimits,
        public_url: Option<String>,
        metrics: Arc<Metrics>,
    ) -> anyhow::Result<Self> {
        let delivered_through = Arc::new(AtomicU64::new(0));
        let tenants_delivered = Arc::new(TenantsDelivered::default());
        let anchors = Arc::new(AnchorTracking::default());
        let on_delivered = Arc::new(DeliveredHook::default());
        let deliver = Box::new(Tracked {
            inner: first,
            delivered_through: delivered_through.clone(),
            tenants_delivered: tenants_delivered.clone(),
            anchors: anchors.clone(),
            on_delivered: on_delivered.clone(),
        });
        let lanes = Arc::new(Lanes {
            make,
            runtime: Arc::default(),
            limits,
            public_url: public_url.clone(),
            metrics: metrics.clone(),
            delivered_through: delivered_through.clone(),
            tenants_delivered: tenants_delivered.clone(),
            anchors: anchors.clone(),
            on_delivered: on_delivered.clone(),
            reads: Arc::default(),
            gate: std::sync::OnceLock::new(),
            tenants: Mutex::new(LaneSet::default()),
        });
        let term = Arc::new(SinkTerm {
            anchors: anchors.clone(),
            lanes: lanes.clone(),
            rebuild: std::sync::OnceLock::new(),
        });
        Ok(Self {
            lanes,
            queue: Queue::start_with(
                deliver,
                limits,
                QueueRole::Checkpoints,
                metrics,
                Some(Box::new(term.clone())),
            )?,
            public_url,
            kind: SinkKind::Webhook,
            delivered_through,
            tenants_delivered,
            anchors,
            term,
            on_delivered,
        })
    }

    /// Deliver only in the terms `gate` admits ([`Queue::gate`]): at each new term what an
    /// earlier term queued is dropped from memory and [`on_new_term`](Self::on_new_term)
    /// says what to ship first. The first call wins.
    pub fn gate(&self, gate: crate::cluster::Workers) {
        self.lanes.gate(&gate);
        self.queue.gate(gate);
    }

    /// What the sink ships first in each new term of a gated sink, read from the log under
    /// that term's scope (the anchors not delivered yet; on Postgres, the newest checkpoint
    /// again, since another node may have queued and not delivered it). Set once.
    pub fn on_new_term(&self, f: impl Fn() -> Vec<Shipped> + Send + Sync + 'static) {
        let _ = self.term.rebuild.set(Box::new(f));
    }

    /// How the lanes of the tenants' chains read the anchors that no delivery is known of, oldest
    /// first: a lane's thread asks `f` for them before it delivers anything, when it starts and
    /// in each new term of a gated sink. `f` is given the tenants of all the lanes that wait for
    /// it, and answers for each, in that order; it is never called twice at a time. A lane whose
    /// read failed asks again, as [`Settle::first`] says. Set once, before the log's signer
    /// starts.
    pub fn on_lane_start(
        &self,
        f: impl Fn(&[String]) -> Vec<Result<Vec<Anchor>, String>> + Send + Sync + 'static,
    ) {
        let _ = self.lanes.reads.read.set(Box::new(f));
    }

    /// `[server] public_url`, as each shipped item names it.
    pub fn public_url(&self) -> Option<String> {
        self.public_url.clone()
    }

    /// A producer end for the audit log's checkpoint hook.
    pub fn handle(&self) -> SinkHandle {
        SinkHandle {
            queue: self.queue.handle(),
            lanes: self.lanes.clone(),
            public_url: self.public_url.clone(),
            delivered_through: self.delivered_through.clone(),
            tenants_delivered: self.tenants_delivered.clone(),
            anchors: self.anchors.clone(),
        }
    }

    /// Run `f` on the delivery thread after each anchor is delivered (the server records
    /// `shipped_at` with it). Set once; a second call is ignored.
    pub fn on_anchor_delivered(&self, f: impl Fn(&Anchor) + Send + Sync + 'static) {
        let _ = self.anchors.on_delivered.set(Box::new(f));
    }

    /// Run `f` on the delivery thread after each item is delivered, checkpoint or anchor (on
    /// Postgres the server records the delivery in `checkpoint_deliveries`, ADR-0037 section
    /// 7). Set once; a second call is ignored. `f` blocks the delivery thread while it runs.
    pub fn on_delivered(&self, f: impl Fn(&Shipped) + Send + Sync + 'static) {
        let _ = self.on_delivered.set.set(Box::new(f));
    }

    /// Run `f` in the place of the hook that [`on_delivered`](Self::on_delivered) set.
    #[cfg(test)]
    pub(crate) fn on_delivered_instead(&self, f: impl Fn(&Shipped) + Send + Sync + 'static) {
        let _ = self.on_delivered.instead.set(Box::new(f));
    }

    /// The anchor through `through_seq` is queued and not yet delivered.
    pub fn anchor_pending(&self, through_seq: u64) -> bool {
        self.handle().anchor_pending(through_seq)
    }

    /// The highest checkpoint seq known to be delivered ([`SinkHandle::delivered_through`]).
    pub fn delivered_through(&self) -> Option<u64> {
        match self.delivered_through.load(Ordering::Acquire) {
            0 => None,
            n => Some(n),
        }
    }

    /// [`SinkHandle::delivered_through_in`].
    pub fn delivered_through_in(&self, tenant: Option<&str>) -> Option<u64> {
        self.handle().delivered_through_in(tenant)
    }

    /// The tenant `tenant` is no longer served: the lane of its chain delivers what it holds
    /// for at most a minute and stops (`Lanes`); what is left then counts as dropped. A later
    /// item of its chain starts a new one.
    pub fn retire_lane(&self, tenant: &str) {
        self.lanes.retire(tenant);
    }

    /// [`retire_lane`](Self::retire_lane) every lane of a tenant `served` does not name.
    pub fn retire_lanes_except(&self, served: impl Fn(&str) -> bool) {
        self.lanes.retire_except(served);
    }

    /// Tests: the tenants whose chains have a lane.
    #[cfg(test)]
    pub(crate) fn lane_tenants(&self) -> Vec<String> {
        self.lanes.running()
    }

    /// The tenants whose lane of the sink is degraded (lagging, failing or full), by name:
    /// which chain makes the sink read as degraded when the default chain's queue does not.
    pub fn degraded_lanes(&self) -> Vec<String> {
        self.lanes.degraded()
    }

    /// Try again to start the lanes of tenants' chains whose thread does not run (it could
    /// not be started, or ended on its own), each after its own wait. The server calls it on
    /// a timer ([`crate::tenancy::workers::retry_held_ticks`]); a status read starts nothing.
    pub(crate) fn retry_lanes(&self) {
        self.lanes.retry();
    }

    /// The configured kind (`webhook`, `file` or `s3`).
    pub fn kind(&self) -> SinkKind {
        self.kind
    }

    /// How the sink is keeping up now, which `/readyz` reports ([`SinkHandle::status`]).
    pub fn status(&self) -> SinkStatus {
        self.handle().status()
    }

    /// Stop after delivering what is queued, in every lane, giving up at `grace`. Blocks
    /// (call it from a blocking context); a request already in flight can add its timeout.
    pub fn shutdown(&self, grace: Duration) {
        let at = instant_after(Instant::now(), grace);
        self.queue.stop(at);
        self.lanes.shutdown_by(at);
        self.queue.shutdown_by(at);
    }
}

/// How many waiting items [`Settle::refill`] is asked for at a time: half the queue, at least
/// one (SR-98).
fn refill_room(capacity: usize) -> usize {
    (capacity / 2).max(1)
}

/// How often a gated delivery thread looks again at whether the node serves, while it does
/// not (or while an item waits for its retry).
const GATE_POLL: Duration = Duration::from_millis(100);

/// What a delivery thread runs its deliveries on.
enum DeliveryRuntime {
    /// A runtime of its own.
    Own(tokio::runtime::Runtime),
    /// The one the lanes share, which outlives the thread ([`LanesRuntime`]).
    Shared(tokio::runtime::Handle),
}

impl DeliveryRuntime {
    fn new(on: Option<&LanesRuntime>) -> std::io::Result<Self> {
        match on {
            Some(lanes) => lanes.handle().map(Self::Shared),
            None => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map(Self::Own),
        }
    }

    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        match self {
            Self::Own(rt) => rt.block_on(f),
            Self::Shared(rt) => rt.block_on(f),
        }
    }
}

/// The delivery thread. It delivers on `on`, or on a runtime of its own.
fn run<T: QueueItem>(
    shared: Arc<Shared<T>>,
    deliver: Box<dyn Deliver<T>>,
    on: Option<Arc<LanesRuntime>>,
) {
    let section = shared.role.section();
    let mut jitter = Jitter::new();
    let Some(rt) = runtime(&shared, &mut jitter, on.as_deref()) else {
        return;
    };
    if shared.gate.get().is_none() {
        // Gated, it asks in each term it enters.
        put_first(&shared, None);
    }
    loop {
        // Next item, or stop.
        let Some((item, term)) = next_item(&shared) else {
            return;
        };
        let scope = term.map(|(term, epoch)| crate::cluster::Scope::Term { term, epoch });
        let gate = shared.gate.get();
        let mut attempt = item.item.attempts();
        loop {
            // A lane waits for its place first, so that what is checked below still holds
            // when the request goes out. The wait is no attempt: it counts no failure and
            // makes no later one wait longer.
            let stop_at = || {
                let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                st.stop_at
            };
            let stopped = || stop_at().is_some_and(|t| Instant::now() >= t);
            let ended = || matches!((gate, term), (Some(g), Some(t)) if !g.still(t));
            let place = on
                .as_deref()
                .map(|lanes| rt.block_on(lanes.place(stop_at, || ended() || stopped())));
            // A gated item is delivered only while its term is served: the node that queued
            // it may have lost the lead, and the next leader delivers what is owed.
            if ended() {
                let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.retired && term == st.retired_in {
                    return; // What it holds is counted at its end, this item too.
                }
                tracing::info!(
                    item = %item.item.log_id(),
                    "{section} the term this item was queued in is over: not delivered by \
                     this node (the leader delivers what is owed)"
                );
                st.in_flight = None;
                shared.gauges(&st);
                break;
            }
            if matches!(place, Some(None)) {
                let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                tracing::error!(
                    item = %item.item.log_id(),
                    undelivered = st.queue.len() + 1,
                    "{section} stopping with items not delivered"
                );
                return;
            }
            let result =
                crate::cluster::Scope::run(scope, || rt.block_on(deliver.deliver(&item.item)));
            drop(place);
            // Tell the hook first, outside the lock: it may write to disk.
            let wait = crate::cluster::Scope::run(scope, || match &result {
                Ok(()) => {
                    shared.settled(&item.item, Settled::Delivered);
                    Duration::ZERO
                }
                Err(_) => {
                    let attempts = attempt.saturating_add(1);
                    if shared.role.give_up().is_some_and(|n| attempts >= n) {
                        shared.settled(&item.item, Settled::GaveUp { attempts });
                        Duration::ZERO
                    } else {
                        let wait = shared.limits.backoff.delay(attempts - 1, jitter.unit());
                        shared.settled(&item.item, Settled::Retry { attempts, wait });
                        wait
                    }
                }
            });
            let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            match result {
                Ok(()) => {
                    st.note_delivered();
                    st.failing_since = None;
                    st.last_error = None;
                    shared.gauges(&st);
                    shared.delivered.fetch_add(1, Ordering::Relaxed);
                    shared
                        .role
                        .delivered(&shared.metrics, shared.own.as_deref());
                    break;
                }
                Err(e) => {
                    shared.role.failed(&shared.metrics, shared.own.as_deref());
                    st.failing_since.get_or_insert_with(Instant::now);
                    attempt = attempt.saturating_add(1);
                    if shared.role.give_up().is_some_and(|n| attempt >= n) {
                        // Given up: counted as dropped. `failing_since` stays until a later
                        // delivery succeeds, so a receiver that stays down still degrades.
                        tracing::error!(
                            item = %item.item.log_id(),
                            attempts = attempt,
                            error = %e,
                            "{section} delivery failed on every attempt; dropped"
                        );
                        st.last_error = Some(e);
                        st.in_flight = None;
                        shared.role.dropped(&shared.metrics, shared.own.as_deref());
                        shared.gauges(&st);
                        break;
                    }
                    tracing::warn!(
                        item = %item.item.log_id(),
                        attempt = attempt - 1,
                        error = %e,
                        "{section} delivery failed; retrying"
                    );
                    st.last_error = Some(e);
                    let until = instant_after(Instant::now(), wait);
                    // Sleep, but wake for a shutdown whose deadline has passed, and (gated)
                    // look at the term again now and then.
                    loop {
                        let now = Instant::now();
                        if st.stop_at.is_some_and(|t| now >= t) {
                            tracing::error!(
                                item = %item.item.log_id(),
                                undelivered = st.queue.len() + 1,
                                "{section} stopping with items not delivered"
                            );
                            return;
                        }
                        if now >= until {
                            break;
                        }
                        if let (Some(g), Some(t)) = (gate, term) {
                            if !g.still(t) {
                                break;
                            }
                        }
                        let mut d = until - now;
                        if let Some(t) = st.stop_at {
                            d = d.min(t.saturating_duration_since(now));
                        }
                        if gate.is_some() {
                            d = d.min(GATE_POLL);
                        }
                        st = shared
                            .wake
                            .wait_timeout(st, d)
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                }
            }
        }
    }
}

/// The delivery thread's runtime. One that cannot be built is tried again with the queue's
/// backoff, the failure shown in the queue's status, until it is built or the queue stops
/// (`None`): the items stay queued meanwhile.
fn runtime<T: QueueItem>(
    shared: &Shared<T>,
    jitter: &mut Jitter,
    on: Option<&LanesRuntime>,
) -> Option<DeliveryRuntime> {
    let section = shared.role.section();
    let mut attempt: u32 = 0;
    loop {
        let e = match DeliveryRuntime::new(on) {
            Ok(rt) => {
                if attempt > 0 {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.failing_since = None;
                    st.last_error = None;
                }
                return Some(rt);
            }
            Err(e) => e,
        };
        tracing::error!(error = %e, "{section} cannot start its runtime; trying again");
        let wait = shared.limits.backoff.delay(attempt, jitter.unit());
        attempt = attempt.saturating_add(1);
        let until = instant_after(Instant::now(), wait);
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.failing_since.get_or_insert_with(Instant::now);
        st.last_error = Some(format!("cannot start its runtime: {e}"));
        loop {
            let now = Instant::now();
            if st.stop_at.is_some_and(|t| now >= t) {
                return None;
            }
            if now >= until {
                break;
            }
            let mut d = until - now;
            if let Some(t) = st.stop_at {
                d = d.min(t.saturating_duration_since(now));
            }
            st = shared
                .wake
                .wait_timeout(st, d)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// The next item to deliver, with the term it belongs to (`None` ungated); `None` when the
/// queue stops. Gated, it waits while the node does not serve, and enters each new term
/// first ([`enter_term`]); an item of another term than the queue's is dropped unsent.
fn next_item<T: QueueItem>(shared: &Shared<T>) -> Option<(Queued<T>, Option<Term>)> {
    let section = shared.role.section();
    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    // Asked the hook for waiting items since the last wake-up.
    let mut refilled = false;
    // When the hook is to be asked again with nothing pushed ([`Settle::refill_again`]).
    let mut ask_at: Option<Instant> = None;
    loop {
        let stopping = st.stop_at.is_some_and(|t| Instant::now() >= t);
        if stopping {
            if !st.queue.is_empty() {
                tracing::error!(
                    undelivered = st.queue.len(),
                    "{section} stopping with items not delivered"
                );
            }
            return None;
        }
        if let Some(gate) = shared.gate.get() {
            match gate.term() {
                // A retired queue delivers in the term it was retired in only, and ends with
                // what it holds, which is then counted.
                term if st.retired && term != st.retired_in => return None,
                None => {
                    // Not serving: deliver nothing, look again soon (or at a stop).
                    if st.stop_at.is_some() {
                        return None;
                    }
                    st = shared
                        .wake
                        .wait_timeout(st, GATE_POLL)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                    continue;
                }
                Some(t) if st.term != Some(t) => {
                    drop(st);
                    enter_term(shared, t);
                    st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    refilled = false;
                    ask_at = None;
                    continue;
                }
                Some(_) => {}
            }
        }
        if let Some(q) = st.queue.pop_front() {
            if shared.gate.get().is_some() && q.term != st.term {
                // Queued in a term that is over: the leader of the next delivers what is owed.
                tracing::info!(
                    item = %q.item.log_id(),
                    "{section} an item of an earlier term is not delivered by this node"
                );
                shared.gauges(&st);
                continue;
            }
            st.in_flight = Some(InFlight {
                since: q.since,
                since_wall: q.since_wall,
                term: q.term,
                mark: q.item.mark(),
            });
            let term = st.term;
            return Some((q, term));
        }
        if st.stop_at.is_some() {
            return None; // stopping and nothing left
        }
        if !refilled {
            // Empty: take the next items waiting elsewhere, if any (SR-93). Outside the
            // lock, since the hook may read from disk; gated, under the term's scope.
            refilled = true;
            ask_at = None;
            let term = st.term;
            drop(st);
            let scope = term.map(|(term, epoch)| crate::cluster::Scope::Term { term, epoch });
            let more = crate::cluster::Scope::run(scope, || shared.refill());
            st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if !more.is_empty() {
                let (since, since_wall) = (Instant::now(), SystemTime::now());
                for item in more.into_iter().rev() {
                    st.queue.push_front(Queued {
                        item,
                        since,
                        since_wall,
                        term,
                    });
                }
                shared.gauges(&st);
            }
            continue;
        }
        st = if let Some(wait) = shared.refill_again() {
            // Ask the hook again after `wait` even with nothing pushed (items wait elsewhere
            // and could not be read, or the hook looks again now and then). Gated, the term
            // is looked at every `GATE_POLL` meanwhile, but the hook is asked only once `wait`
            // is over: a new term or a push asks it at once.
            let now = Instant::now();
            let at = *ask_at.get_or_insert_with(|| instant_after(now, wait));
            if now >= at {
                ask_at = None;
                refilled = false;
                st
            } else {
                let mut d = at - now;
                if shared.gate.get().is_some() {
                    d = d.min(GATE_POLL);
                }
                let (st, timeout) = shared
                    .wake
                    .wait_timeout(st, d)
                    .unwrap_or_else(|e| e.into_inner());
                if !timeout.timed_out() {
                    // Woken: something was pushed, or the queue stops.
                    ask_at = None;
                    refilled = false;
                }
                st
            }
        } else if shared.gate.get().is_some() {
            // Gated: wake now and then to see a new term even with nothing pushed.
            let (st, timeout) = shared
                .wake
                .wait_timeout(st, GATE_POLL)
                .unwrap_or_else(|e| e.into_inner());
            if timeout.timed_out() {
                // Nothing new: no need to ask the hook again before something is pushed.
                st
            } else {
                refilled = false;
                st
            }
        } else {
            let st = shared.wake.wait(st).unwrap_or_else(|e| e.into_inner());
            refilled = false;
            st
        };
    }
}

/// A gated queue enters the term `term`: the items of earlier terms are dropped (the hook's
/// `clear`), and what the hook rebuilds goes at the front, all under the term's scope.
fn enter_term<T: QueueItem>(shared: &Shared<T>, term: (u64, u64)) {
    let section = shared.role.section();
    let clear = || {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = st.queue.len();
        st.queue.retain(|q| q.term == Some(term));
        let dropped = before - st.queue.len();
        st.term = Some(term);
        shared.gauges(&st);
        if dropped > 0 {
            tracing::info!(
                dropped,
                term = term.0,
                epoch = term.1,
                "{section} a new term: items queued in an earlier one are dropped from memory, \
                 and what is owed is read again"
            );
        }
    };
    let scope = Some(crate::cluster::Scope::Term {
        term: term.0,
        epoch: term.1,
    });
    let front = crate::cluster::Scope::run(scope, || match &shared.settle {
        Some(s) => s.begin_term(term, &clear),
        None => {
            clear();
            Vec::new()
        }
    });
    if !front.is_empty() {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.put_front(front, Some(term));
        shared.gauges(&st);
    }
    crate::cluster::Scope::run(scope, || put_first(shared, Some(term)));
    shared.wake.notify_all();
}

/// Queue in `term` what the hook says may have to go first ([`Settle::first`]), each item in its
/// place, but for those the queue has. On the delivery thread, with nothing in flight.
fn put_first<T: QueueItem>(shared: &Shared<T>, term: Option<Term>) {
    let first = shared
        .settle
        .as_ref()
        .map_or_else(Vec::new, |s| read_first(shared, s.as_ref(), term));
    if first.is_empty() {
        return;
    }
    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    for item in first {
        if item.mark().is_none_or(|m| st.has(&m, term) == Put::Queued) {
            st.place(Queued {
                item,
                since: Instant::now(),
                since_wall: SystemTime::now(),
                term,
            });
        }
    }
    shared.gauges(&st);
}

/// Ask the hook what goes first in `term`. A failed read is made again after the queue's
/// backoff, until one succeeds, `term` ends or the queue stops; a queue that has a grace then
/// delivers what it holds.
///
/// It also ends after [`Settle::first_within`], so that one row that cannot be read does not
/// hold back a chain's items for good. That is the period of the job that reads the same rows
/// and queues what it finds (`sink/owed.rs`), so a longer wait gives nothing that its next run
/// does not.
fn read_first<T: QueueItem>(
    shared: &Shared<T>,
    settle: &dyn Settle<T>,
    term: Option<Term>,
) -> Vec<T> {
    let section = shared.role.section();
    let state = || shared.state.lock().unwrap_or_else(|e| e.into_inner());
    let ended = || matches!((shared.gate.get(), term), (Some(g), Some(t)) if !g.still(t));
    let over = || state().stop_at.is_some() || ended();
    let mut jitter = Jitter::new();
    let (mut attempt, mut last_try) = (0_u32, None);
    loop {
        let error = match settle.first(term, &over) {
            Ok(first) => return first,
            Err(e) => e,
        };
        if !over() {
            let now = Instant::now();
            let last = *last_try.get_or_insert_with(|| instant_after(now, settle.first_within()));
            if now >= last {
                tracing::error!(
                    error = %error,
                    attempts = attempt.saturating_add(1),
                    "{section} the log could not be read for what goes first: the queue goes \
                     on without it"
                );
                return Vec::new();
            }
            if attempt == 0 {
                tracing::warn!(
                    error = %error,
                    "{section} the log could not be read for what goes first; trying again \
                     before anything is delivered"
                );
            }
            let wait = shared.limits.backoff.delay(attempt, jitter.unit());
            attempt = attempt.saturating_add(1);
            let until = instant_after(now, wait).min(last);
            let mut st = state();
            while st.stop_at.is_none() && !ended() {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                st = shared
                    .wake
                    .wait_timeout(st, left.min(GATE_POLL))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        if ended() {
            return Vec::new(); // The next term reads again.
        }
        if over() {
            tracing::warn!(
                error = %error,
                "{section} stopping before the log was read for what goes first: the queue \
                 delivers what it holds"
            );
            return Vec::new();
        }
    }
}

/// The extra CA certificates of `[audit.sink] ca_pem_path` (none when unset), read once.
///
/// # Errors
///
/// The file cannot be read or holds no PEM certificate; the message names the key and path.
fn sink_roots(cfg: &SinkSection) -> anyhow::Result<Vec<reqwest::Certificate>> {
    let Some(path) = cfg.ca_pem_path.as_deref() else {
        return Ok(Vec::new());
    };
    let fail = |e: String| {
        anyhow::anyhow!(
            "[audit.sink] ca_pem_path {:?}: {e}",
            path.display().to_string()
        )
    };
    let roots = crate::idp::jwks::read_ca_pem(path).map_err(fail)?;
    // Build once here so a certificate that is not a usable trust anchor fails at start,
    // naming the file, and not as a client-build error without it.
    sink_client(Duration::from_secs(1), &roots).map_err(|e| {
        fail(format!(
            "a certificate cannot be used as a trust anchor ({})",
            crate::idp::jwks::error_chain(&e)
        ))
    })?;
    let endpoint = cfg.url.as_deref().or(cfg.endpoint.as_deref());
    if endpoint.is_some_and(|u| u.starts_with("http://")) {
        tracing::warn!(
            "[audit.sink] ca_pem_path is set but the sink's URL is http://: the CA is not used \
             and requests are not encrypted"
        );
    }
    Ok(roots)
}

/// The HTTP client of a webhook or S3 sink: `timeout` per request, no redirects followed, and
/// the built-in web PKI roots plus `extra_roots` (`ca_pem_path`) trusted.
fn sink_client(
    timeout: Duration,
    extra_roots: &[reqwest::Certificate],
) -> reqwest::Result<reqwest::Client> {
    client_builder(timeout, extra_roots).build()
}

/// [`sink_client`], before it is built.
fn client_builder(
    timeout: Duration,
    extra_roots: &[reqwest::Certificate],
) -> reqwest::ClientBuilder {
    extra_roots.iter().fold(
        attenuo_tls::http_client_builder(attenuo_tls::Peer::AuditSink)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none()),
        |b, c| b.add_root_certificate(c.clone()),
    )
}

/// A failed request as the sink logs it: reqwest's error without the URL (its query may hold
/// a credential, SR-94), followed by its causes, so a TLS failure names itself (`invalid peer
/// certificate: UnknownIssuer`) and is not only `error sending request`.
fn request_failed(e: reqwest::Error) -> String {
    format!(
        "request failed: {}",
        crate::idp::jwks::error_chain(&e.without_url())
    )
}

/// `POST` the shipped checkpoint as JSON.
#[derive(Debug, Clone)]
pub struct WebhookDeliver {
    client: reqwest::Client,
    url: String,
    bearer: Option<String>,
}

impl WebhookDeliver {
    /// A webhook deliverer for `url`, with `bearer` as `Authorization: Bearer` when set. Each
    /// request times out after `timeout`; redirects are not followed. `extra_roots` are
    /// trusted in addition to the built-in web PKI roots.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built.
    pub fn new(
        url: String,
        bearer: Option<String>,
        timeout: Duration,
        extra_roots: &[reqwest::Certificate],
    ) -> anyhow::Result<Self> {
        let client = sink_client(timeout, extra_roots)?;
        Ok(Self {
            client,
            url,
            bearer,
        })
    }
}

#[async_trait]
impl Deliver for WebhookDeliver {
    async fn deliver(&self, s: &Shipped) -> Result<(), String> {
        let req = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        let req = match s {
            Shipped::Checkpoint(c) => req
                .header("x-attenuo-checkpoint-seq", c.checkpoint.seq.to_string())
                .header("x-attenuo-checkpoint-sha256", &c.checkpoint_sha256),
            Shipped::Anchor(a) => req
                .header(
                    "x-attenuo-anchor-through-seq",
                    a.anchor.through_seq.to_string(),
                )
                .header("x-attenuo-anchor-sha256", &a.anchor_sha256),
        };
        // A tenant's item names its chain in a header too (the body names it already): the
        // receiver keeps each chain apart. The default chain's requests are as before.
        let mut req = match s.tenant() {
            Some(t) => req.header("x-attenuo-tenant", t),
            None => req,
        }
        .body(s.to_canonical_json());
        if let Some(t) = &self.bearer {
            req = req.bearer_auth(t);
        }
        // The URL is left out of the error: its query may hold a credential (SR-94).
        let resp = req.send().await.map_err(request_failed)?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("receiver answered {status}"))
        }
    }
}

/// Append one JSON line per checkpoint and sync it. A tenant's items go to a file of the same
/// name in a directory named after the tenant, next to the file: `<dir>/<tenant>/<name>`.
#[derive(Debug)]
pub struct FileDeliver {
    path: PathBuf,
}

impl FileDeliver {
    /// The file the items of `tenant`'s chain go to (`None`: the default chain, the
    /// configured file itself).
    pub fn path_for(&self, tenant: Option<&str>) -> PathBuf {
        match tenant {
            None => self.path.clone(),
            Some(t) => {
                let dir = self
                    .path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(""));
                let name = self.path.file_name().unwrap_or_default();
                dir.join(t).join(name)
            }
        }
    }
}

impl FileDeliver {
    /// A sink appending to `path`, checked at startup.
    ///
    /// # Errors
    ///
    /// When `path` cannot be opened for appending (missing directory, no permission); the message
    /// names the path.
    pub fn new(path: PathBuf) -> anyhow::Result<Self> {
        open_append(&path)
            .map_err(|e| anyhow::anyhow!("[audit.sink] path {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

fn open_append(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

#[async_trait]
impl Deliver for FileDeliver {
    async fn deliver(&self, s: &Shipped) -> Result<(), String> {
        // Opened per line, so an operator's rotation (rename, new file) is picked up.
        let path = self.path_for(s.tenant());
        let write = || -> std::io::Result<()> {
            if s.tenant().is_some() {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
            }
            let mut f = open_append(&path)?;
            f.write_all(s.to_line().as_bytes())?;
            f.sync_data()
        };
        write().map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// `PUT` each checkpoint as `<endpoint>/<bucket>/<prefix><seq>-<sha16>.json`, signed with
/// AWS Signature Version 4.
#[derive(Debug, Clone)]
pub struct S3Deliver {
    client: reqwest::Client,
    endpoint: String,
    bucket: String,
    region: String,
    prefix: String,
    creds: S3Credentials,
}

impl S3Deliver {
    fn from_config(
        cfg: &SinkSection,
        timeout: Duration,
        extra_roots: &[reqwest::Certificate],
    ) -> anyhow::Result<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let access_key_id = cfg
            .access_key_id
            .clone()
            .or_else(|| env("AWS_ACCESS_KEY_ID"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[audit.sink] kind = \"s3\" needs access_key_id (or AWS_ACCESS_KEY_ID)"
                )
            })?;
        let secret_access_key = cfg
            .secret_access_key
            .clone()
            .or_else(|| env("AWS_SECRET_ACCESS_KEY"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[audit.sink] kind = \"s3\" needs secret_access_key (or AWS_SECRET_ACCESS_KEY)"
                )
            })?;
        Self::new(
            cfg.endpoint.clone().unwrap_or_default(),
            cfg.bucket.clone().unwrap_or_default(),
            cfg.region.clone().unwrap_or_else(|| "us-east-1".into()),
            cfg.prefix
                .clone()
                .unwrap_or_else(|| "attenuo/checkpoints/".into()),
            S3Credentials {
                access_key_id,
                secret_access_key,
                session_token: cfg
                    .session_token
                    .clone()
                    .or_else(|| env("AWS_SESSION_TOKEN")),
            },
            timeout,
            extra_roots,
        )
    }

    /// An S3 deliverer for `bucket` at `endpoint` (a trailing `/` is dropped), naming objects
    /// under `prefix`. Each request times out after `timeout`; redirects are not followed.
    /// `extra_roots` are trusted in addition to the built-in web PKI roots. The credentials
    /// are kept as given: nothing refreshes them (temporary ones need a restart).
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built, or `endpoint` is not a base URL with a host as the
    /// URL parser reads it (`check_s3_endpoint`).
    pub fn new(
        endpoint: String,
        bucket: String,
        region: String,
        prefix: String,
        creds: S3Credentials,
        timeout: Duration,
        extra_roots: &[reqwest::Certificate],
    ) -> anyhow::Result<Self> {
        check_s3_endpoint(&endpoint).map_err(|e| anyhow::anyhow!("S3 endpoint {e}"))?;
        let client = sink_client(timeout, extra_roots)?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket,
            region,
            prefix,
            creds,
        })
    }

    /// The object key for `s`: `<prefix><seq>-<sha16>.json` for a checkpoint,
    /// `<prefix>anchor-<through_seq>-<sha16>.json` for an anchor (seqs in 20 digits). A
    /// tenant's items go under a prefix of their own, `<prefix><tenant>/` (plan PR 5, part
    /// 5c); the default chain's keys are as before. A tenant name starts with a letter, so a
    /// tenant's keys sort after every checkpoint key of the default chain.
    pub fn key(&self, s: &Shipped) -> String {
        let short = |h: &str| h[..16.min(h.len())].to_string();
        let prefix = chain_prefix(&self.prefix, s.tenant());
        match s {
            Shipped::Checkpoint(c) => format!(
                "{prefix}{:020}-{}.json",
                c.checkpoint.seq,
                short(&c.checkpoint_sha256)
            ),
            Shipped::Anchor(a) => format!(
                "{prefix}anchor-{:020}-{}.json",
                a.anchor.through_seq,
                short(&a.anchor_sha256)
            ),
        }
    }
}

/// The S3 prefix of a chain's objects: `prefix` for the default chain, `<prefix><tenant>/` for
/// a tenant's.
pub(crate) fn chain_prefix(prefix: &str, tenant: Option<&str>) -> String {
    match tenant {
        None => prefix.to_string(),
        Some(t) => format!("{prefix}{t}/"),
    }
}

#[async_trait]
impl Deliver for S3Deliver {
    async fn deliver(&self, s: &Shipped) -> Result<(), String> {
        let body = s.to_canonical_json();
        let path = format!(
            "/{}/{}",
            uri_encode(&self.bucket, true),
            uri_encode(&self.key(s), false)
        );
        let url = format!("{}{}", self.endpoint, path);
        let amz_date = amz_date(SystemTime::now());
        let digest = Sha256::digest(&body);
        let payload_hash = hex::encode(digest);
        let headers = s3_put_headers(
            signed_host(&self.endpoint),
            &digest,
            &amz_date,
            self.creds.session_token.as_deref(),
        );
        let auth = sigv4_authorization(&SigV4Request {
            method: "PUT",
            canonical_uri: &path,
            canonical_query: "",
            headers: &headers,
            payload_sha256: &payload_hash,
            region: &self.region,
            service: "s3",
            amz_date: &amz_date,
            creds: &self.creds,
        });
        let mut req = self
            .client
            .put(&url)
            .body(body)
            .header("authorization", auth);
        for (k, v) in &headers {
            if k != "host" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        let resp = req.send().await.map_err(request_failed)?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            match s3_error_code(resp).await {
                Some(code) => Err(format!("S3 answered {status} ({code})")),
                None => Err(format!("S3 answered {status}")),
            }
        }
    }
}

/// Most bytes of an S3 error answer read to find its `<Code>`.
const S3_ERROR_BODY_MAX: usize = 4096;

/// The `<Code>` of an S3 error answer (`SignatureDoesNotMatch`, `ExpiredToken`,
/// `InvalidTokenId`, `AccessDenied`, ...), which tells a wrong secret from an expired session
/// token where the status alone (403) does not. At most [`S3_ERROR_BODY_MAX`] bytes are read;
/// a code that is not a short run of ASCII letters and digits is not reported, so the store
/// cannot put arbitrary text in the log.
async fn s3_error_code(mut resp: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    while body.len() < S3_ERROR_BODY_MAX {
        match resp.chunk().await {
            Ok(Some(c)) => body.extend_from_slice(&c),
            _ => break,
        }
    }
    body.truncate(S3_ERROR_BODY_MAX);
    s3_error_code_of(&body)
}

/// The headers of the sink's PutObject, every one of them signed: `content-type`, `host`,
/// `x-amz-checksum-sha256` (base64 of the body's SHA-256), `x-amz-content-sha256` (its hex),
/// `x-amz-date`, `x-amz-sdk-checksum-algorithm` (`SHA256`) and, with STS credentials,
/// `x-amz-security-token`.
///
/// The checksum pair is what an upload into an Object Lock bucket with a retention period
/// needs: AWS's PutObject reference says "The `Content-MD5` or `x-amz-sdk-checksum-algorithm`
/// header is required", and that `x-amz-sdk-checksum-algorithm` must come with the matching
/// `x-amz-checksum-<algorithm>` header, here `x-amz-checksum-sha256`, "the Base64 encoded,
/// 256-bit SHA256 digest of the object". S3 also checks the body against it (`BadDigest` on
/// a mismatch). SHA-256 because the sink computes it already; no MD5 is needed.
fn s3_put_headers(
    host: String,
    body_sha256: &[u8],
    amz_date: &str,
    session_token: Option<&str>,
) -> Vec<(String, String)> {
    use base64::Engine as _;
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("host".to_string(), host),
        (
            "x-amz-checksum-sha256".to_string(),
            base64::engine::general_purpose::STANDARD.encode(body_sha256),
        ),
        ("x-amz-content-sha256".to_string(), hex::encode(body_sha256)),
        ("x-amz-date".to_string(), amz_date.to_string()),
        (
            "x-amz-sdk-checksum-algorithm".to_string(),
            "SHA256".to_string(),
        ),
    ];
    if let Some(t) = session_token {
        headers.push(("x-amz-security-token".to_string(), t.to_string()));
    }
    headers
}

/// Is `endpoint` an S3 base URL as the HTTP client reads it (SR-119)? It must parse, have a
/// host, and have no path (`/` at most), query or fragment. Without a host, the request URL
/// `<endpoint>/<bucket>/<key>` is `http:///<bucket>/<key>`, which the URL parser reads with
/// the bucket as its host. A backslash, whitespace or a control character is refused: the
/// parser reads `\` as `/` and drops tabs and line breaks.
///
/// # Errors
///
/// A message, after the endpoint (callers name it), saying what is wrong.
pub(crate) fn check_s3_endpoint(endpoint: &str) -> Result<(), String> {
    // The parser reads `\` as `/` and drops tabs and line breaks, so the string the request
    // URL is built from would not be the URL sent (as for `derive = "host"`, SR-56).
    if endpoint
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return Err("holds a backslash, whitespace or a control character".into());
    }
    let url = reqwest::Url::parse(endpoint).map_err(|e| format!("is not a URL ({e})"))?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err("has no host".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "must be a base URL without a path, query or fragment (the HTTP client reads it as \
             path {:?}; requests are path-style: <endpoint>/<bucket>/<key>)",
            url.path()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn cp(seq: u64) -> Checkpoint {
        Checkpoint {
            seq,
            head_hash: format!("{seq:064x}"),
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: None,
        }
    }

    fn limits(capacity: usize, max_lag: Duration) -> SinkLimits {
        SinkLimits {
            capacity,
            max_lag,
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        }
    }

    /// Fails while `fail` is set, and for the items of the chain `fail_tenant` names; records
    /// what it tried and what it delivered.
    #[derive(Default)]
    struct Fake {
        fail: std::sync::atomic::AtomicBool,
        fail_tenant: Mutex<Option<String>>,
        attempts: AtomicUsize,
        tried: Mutex<Vec<u64>>,
        got: Mutex<Vec<u64>>,
        /// What it delivered, with its chain ("" for the default chain).
        chains: Mutex<Vec<(String, u64)>>,
    }

    impl Fake {
        /// What it delivered of the chain `tenant` ("" for the default chain), in order.
        fn of(&self, tenant: &str) -> Vec<u64> {
            self.chains
                .lock()
                .unwrap()
                .iter()
                .filter(|(t, _)| t == tenant)
                .map(|(_, n)| *n)
                .collect()
        }
    }

    struct FakeRef(Arc<Fake>);

    #[async_trait]
    impl Deliver for FakeRef {
        async fn deliver(&self, s: &Shipped) -> Result<(), String> {
            self.0.attempts.fetch_add(1, Ordering::SeqCst);
            // A checkpoint by its seq, an anchor by 1000 plus its boundary.
            let n = match s {
                Shipped::Checkpoint(c) => c.checkpoint.seq,
                Shipped::Anchor(a) => 1000 + a.anchor.through_seq,
            };
            self.0.tried.lock().unwrap().push(n);
            let refused =
                self.0.fail_tenant.lock().unwrap().as_deref() == s.tenant() && s.tenant().is_some();
            if self.0.fail.load(Ordering::SeqCst) || refused {
                return Err("down".into());
            }
            self.0.got.lock().unwrap().push(n);
            self.0
                .chains
                .lock()
                .unwrap()
                .push((s.tenant().unwrap_or_default().to_owned(), n));
            Ok(())
        }
    }

    fn wait_until(mut f: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "timed out");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn backoff_doubles_caps_and_jitters_within_half_to_full() {
        let b = Backoff {
            initial: Duration::from_millis(500),
            max: Duration::from_secs(60),
        };
        assert_eq!(b.ceiling(0), Duration::from_millis(500));
        assert_eq!(b.ceiling(1), Duration::from_secs(1));
        assert_eq!(b.ceiling(3), Duration::from_secs(4));
        assert_eq!(b.ceiling(7), Duration::from_secs(60));
        assert_eq!(b.ceiling(u32::MAX), Duration::from_secs(60));
        assert_eq!(b.delay(1, 0.0), Duration::from_millis(500));
        assert_eq!(b.delay(1, 1.0), Duration::from_secs(1));
        let mut j = Jitter::new();
        let mut distinct = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let u = j.unit();
            assert!((0.0..1.0).contains(&u));
            let d = b.delay(2, u);
            assert!(d >= Duration::from_secs(1) && d <= Duration::from_secs(2));
            distinct.insert(d);
        }
        assert!(distinct.len() > 100, "jitter spreads the delays");
    }

    #[test]
    fn delivers_in_order_and_retries_until_the_sink_recovers() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let metrics = Metrics::new();
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            Some("https://ob.example".into()),
            metrics.clone(),
        )
        .unwrap();
        let h = sink.handle();
        for s in 1..=3 {
            h.push(&cp(s));
        }
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 4);
        assert!(h.status().failing_for.is_some());
        assert_eq!(h.status().last_error.as_deref(), Some("down"));
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 3);
        assert_eq!(*fake.got.lock().unwrap(), vec![1, 2, 3]);
        let st = h.status();
        assert_eq!(
            (st.queued, st.lag, st.failing_for, st.degraded),
            (0, Duration::ZERO, None, false)
        );
        let text = metrics.render();
        assert!(text.contains("attenuo_audit_sink_delivered_total 3\n"));
        assert!(!text.contains("attenuo_audit_sink_failures_total 0\n"));
        assert!(text.contains("attenuo_audit_sink_queue_depth 0\n"));
        sink.shutdown(Duration::from_secs(1));
    }

    /// A gated sink (plan PR 7b-2b): it delivers only while the node serves, an item queued
    /// in one term is never delivered in another, and at each new term what the rebuild says
    /// is owed goes first.
    #[test]
    fn a_gated_sink_delivers_only_in_the_term_its_items_were_queued_in() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        rt.block_on(l.ensure_ready());
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        // What the log says is owed at a new term: here, checkpoint 100.
        sink.on_new_term(|| vec![Shipped::Checkpoint(ShippedCheckpoint::new(&cp(100), None))]);
        sink.gate(crate::cluster::Workers::of(&l));
        let h = sink.handle();
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        h.push(&cp(1));
        // The node loses the lead: checkpoint 1 waits, undelivered.
        l.set_serving(None);
        assert_eq!(h.status().queued, 1, "checkpoint 1 waits, undelivered");
        // A new term: checkpoint 1 is dropped from memory (the queue empties once the delivery
        // thread enters the term), and the rebuild's 100 is tried first. The receiver comes
        // back only then: an attempt of term 1 that had passed its term check just before the
        // lead was lost may still be on its way, and it must meet a receiver that is down, or
        // this test would see it delivered (a delivery already started is not called back).
        l.set_serving(Some(1));
        rt.block_on(l.ensure_ready());
        wait_until(|| h.status().queued == 0);
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() >= 1);
        h.push(&cp(2));
        wait_until(|| h.delivered() >= 2);
        assert_eq!(*fake.got.lock().unwrap(), vec![100, 2]);
        assert_eq!(h.delivered(), 2);
        sink.shutdown(Duration::from_secs(1));
    }

    fn anchor(through: u64) -> Anchor {
        Anchor {
            through_seq: through,
            through_hash: format!("{through:064x}"),
            prune_seq: through + 16,
            prune_entry_hash: "ab".repeat(32),
            previous_through_seq: None,
            archive_sha256: None,
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: None,
        }
    }

    /// A prune's anchor goes through the same queue; `delivered_through` is the highest
    /// checkpoint seq delivered, which an anchor does not move.
    #[test]
    fn anchors_are_shipped_and_delivered_through_tracks_checkpoints() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        assert_eq!(h.delivered_through(), None);
        h.push(&cp(30));
        h.push_anchor(&anchor(20));
        h.push(&cp(31));
        wait_until(|| h.delivered() == 3);
        assert_eq!(*fake.got.lock().unwrap(), vec![30, 1020, 31]);
        assert_eq!(h.delivered_through(), Some(31));
        assert_eq!(sink.delivered_through(), Some(31));
        sink.shutdown(Duration::from_secs(1));
    }

    /// Plan PR 5, part 5c: a tenant's checkpoints move only that tenant's progress, never the
    /// default chain's (which the default prune's guard reads), nor another tenant's; an anchor
    /// of a tenant is tracked apart from the default chain's anchor at the same seq.
    #[test]
    fn each_chain_has_its_own_progress_and_anchors() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |t: &str, seq: u64| Checkpoint {
            tenant: Some(t.into()),
            ..cp(seq)
        };
        h.push(&cp(4));
        h.push(&of("acme", 90));
        h.push(&of("beta", 7));
        assert!(h.push_anchor(&anchor(20)));
        let tenant_anchor = Anchor {
            tenant: Some("acme".into()),
            ..anchor(20)
        };
        assert!(
            h.push_anchor(&tenant_anchor),
            "the default chain's anchor hid acme's"
        );
        wait_until(|| h.delivered() == 5);
        assert_eq!(h.delivered_through(), Some(4));
        assert_eq!(h.delivered_through_in(None), Some(4));
        assert_eq!(h.delivered_through_in(Some("acme")), Some(90));
        assert_eq!(sink.delivered_through_in(Some("beta")), Some(7));
        assert_eq!(h.delivered_through_in(Some("other")), None);
        assert!(h.anchor_delivered(20));
        assert!(h.anchor_delivered_in(Some("acme"), 20));
        assert!(!h.anchor_delivered_in(Some("beta"), 20));
        assert!(
            !h.push_anchor(&tenant_anchor),
            "delivered: not queued again"
        );
        sink.shutdown(Duration::from_secs(1));
    }

    /// Plan PR 5, part 5c, and ADR-0039 section 7: a full queue drops a checkpoint only in
    /// favour of a later one of its own chain. Each tenant chain has a lane of its own, so a
    /// busy tenant pushes out its own older checkpoints only, never the default chain's or
    /// another tenant's, and the default chain's queue holds the default chain's only.
    #[test]
    fn a_full_queue_drops_a_checkpoint_only_for_a_later_one_of_its_chain() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let metrics = Metrics::new();
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(2, Duration::from_secs(3600)),
            None,
            metrics.clone(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |t: &str, seq: u64| Checkpoint {
            tenant: Some(t.into()),
            ..cp(seq)
        };
        let tried = |n: u64| fake.tried.lock().unwrap().contains(&n);
        // Seq 1 and acme's 101 are each in flight in their own lane (failing).
        h.push(&cp(1));
        h.push(&of("acme", 101));
        wait_until(|| tried(1) && tried(101));
        h.push(&cp(2));
        // acme floods its own lane: each push past its capacity drops acme's oldest queued.
        for s in 102..=106 {
            h.push(&of("acme", s));
        }
        assert!(metrics
            .render()
            .contains("attenuo_audit_sink_dropped_total 3\n"));
        // The default chain's queue holds its own checkpoint only, and its depth is the gauge.
        assert_eq!(h.status().queued, 1);
        assert!(metrics
            .render()
            .contains("attenuo_audit_sink_queue_depth 1\n"));
        h.push(&of("beta", 7));
        assert_eq!(sink.lanes.running(), ["acme", "beta"]);
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 6);
        assert_eq!(fake.of(""), [1, 2]);
        assert_eq!(fake.of("acme"), [101, 105, 106]);
        assert_eq!(fake.of("beta"), [7]);
        assert_eq!(h.delivered_through_in(None), Some(2));
        assert_eq!(h.delivered_through_in(Some("acme")), Some(106));
        assert_eq!(h.delivered_through_in(Some("beta")), Some(7));
        sink.shutdown(Duration::from_secs(1));
    }

    /// ADR-0039 section 7: a receiver that keeps refusing one tenant's chain holds up that
    /// chain's lane only. The default chain and another tenant are delivered meanwhile, the
    /// sink reads as degraded while the lane lags, and the lane catches up when the receiver
    /// takes it again; a shutdown delivers what each lane still holds.
    #[test]
    fn a_tenant_chain_the_receiver_refuses_holds_up_no_other_chain() {
        let fake = Arc::new(Fake::default());
        *fake.fail_tenant.lock().unwrap() = Some("acme".into());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_millis(50)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |t: &str, seq: u64| Checkpoint {
            tenant: Some(t.into()),
            ..cp(seq)
        };
        // acme's first, so that one queue for every chain would hold the rest behind it.
        h.push(&of("acme", 101));
        h.push(&cp(1));
        h.push(&of("beta", 7));
        h.push(&cp(2));
        wait_until(|| fake.of("").len() == 2 && fake.of("beta").len() == 1);
        assert_eq!(fake.of(""), [1, 2]);
        assert_eq!(fake.of("beta"), [7]);
        assert!(fake.of("acme").is_empty());
        assert_eq!(h.delivered_through_in(Some("acme")), None);
        // The default chain's queue keeps up; the sink is degraded all the same.
        wait_until(|| h.status().degraded);
        assert!(!h.queue.status().degraded, "{:?}", h.queue.status());
        *fake.fail_tenant.lock().unwrap() = None;
        wait_until(|| h.delivered_through_in(Some("acme")) == Some(101));
        wait_until(|| !h.status().degraded);
        h.push(&of("acme", 102));
        h.push(&cp(3));
        sink.shutdown(Duration::from_secs(5));
        assert_eq!(fake.of("acme"), [101, 102]);
        assert_eq!(fake.of(""), [1, 2, 3]);
    }

    /// A gated sink at a new term: what is owed on a tenant's chain goes to that chain's lane
    /// in the new term, and the default chain's to the default queue.
    #[test]
    fn a_new_term_ships_what_a_tenant_chain_is_owed_in_its_lane() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        rt.block_on(l.ensure_ready());
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let acme = Checkpoint {
            tenant: Some("acme".into()),
            ..cp(200)
        };
        sink.on_new_term(move || {
            vec![
                Shipped::Checkpoint(ShippedCheckpoint::new(&acme, None)),
                Shipped::Checkpoint(ShippedCheckpoint::new(&cp(100), None)),
            ]
        });
        sink.gate(crate::cluster::Workers::of(&l));
        let h = sink.handle();
        wait_until(|| h.delivered() == 2);
        assert_eq!(fake.of(""), [100]);
        assert_eq!(fake.of("acme"), [200]);
        assert_eq!(sink.lanes.running(), ["acme"]);
        assert_eq!(h.delivered_through_in(Some("acme")), Some(200));
        sink.shutdown(Duration::from_secs(1));
    }

    fn owed(tenant: Option<&str>, seq: u64) -> Shipped {
        let cp = Checkpoint {
            tenant: tenant.map(str::to_owned),
            ..cp(seq)
        };
        Shipped::Checkpoint(ShippedCheckpoint::new(&cp, None))
    }

    /// What the log reads as owed is queued once: not while the chain's queue holds that item
    /// or a later checkpoint, waiting or being sent, whichever came first, the item read from
    /// the log or the one its signer pushed. Another chain's item at the same seq, or another
    /// head hash, is another item.
    #[test]
    fn an_owed_checkpoint_already_queued_is_not_queued_again() {
        let term = (1, 0);
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        h.push(&cp(5));
        // Being sent: it is in the queue no more, and still held.
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        assert_eq!(h.push_owed(owed(None, 5), term), Put::Held);
        assert_eq!(h.push_owed(owed(None, 4), term), Put::Held);
        assert_eq!(h.push_owed(owed(Some("acme"), 5), term), Put::Queued);
        assert_eq!(h.push_owed(owed(Some("acme"), 5), term), Put::Held);
        assert_eq!(h.push_owed(owed(None, 7), term), Put::Queued);
        assert_eq!(h.push_owed(owed(None, 7), term), Put::Held);
        assert_eq!(h.push_owed(owed(None, 6), term), Put::Held);
        // The hook of the signing, which may run after the log was read.
        h.push(&cp(7));
        assert_eq!(h.status().queued, 1, "7 waits once behind 5");
        let mut other = cp(7);
        other.head_hash = "ff".repeat(32);
        let other = Shipped::Checkpoint(ShippedCheckpoint::new(&other, None));
        let mark = other.mark().unwrap();
        assert!(!h.holds(None, &mark, term));
        assert_eq!(h.push_owed(other, term), Put::Queued);
        assert!(h.holds(None, &mark, term));
        assert!(!h.holds(Some("acme"), &mark, term));
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 4);
        assert_eq!(fake.of(""), [5, 7, 7]);
        assert_eq!(fake.of("acme"), [5]);
        assert!(!h.holds(None, &mark, term), "delivered");
        sink.shutdown(Duration::from_secs(1));
    }

    /// An item read as owed that this term delivered already, its record lost, is not sent
    /// again: the hooks that record it run once more. An earlier checkpoint is covered by the
    /// one delivered, and there is nothing to record.
    #[test]
    fn an_owed_item_delivered_in_the_term_is_recorded_again_and_not_sent() {
        let term = (1, 0);
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let (recorded, anchors) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (r, a) = (recorded.clone(), anchors.clone());
        sink.on_delivered(move |_| {
            r.fetch_add(1, Ordering::SeqCst);
        });
        sink.on_anchor_delivered(move |_| {
            a.fetch_add(1, Ordering::SeqCst);
        });
        let h = sink.handle();
        h.push(&cp(5));
        h.push_owed(owed(Some("acme"), 5), term);
        let prune = |through| Shipped::Anchor(ShippedAnchor::new(&anchor(through), None));
        assert_eq!(h.push_owed(prune(3), term), Put::Queued);
        assert!(!h.push_anchor(&anchor(3)), "its prune's hook came after");
        assert_eq!(h.push_owed(prune(4), term), Put::Queued);
        wait_until(|| h.delivered() == 4 && recorded.load(Ordering::SeqCst) == 4);
        for (item, put, records) in [
            (owed(None, 5), Put::Delivered, 5),
            (owed(None, 4), Put::Held, 5),
            (owed(Some("acme"), 5), Put::Delivered, 6),
            (prune(3), Put::Delivered, 7),
            (prune(4), Put::Delivered, 8),
        ] {
            let found = h.push_owed(item.clone(), term);
            assert_eq!(found, put, "{item:?}");
            if found == Put::Delivered {
                h.record_again(&item);
            }
            assert_eq!(recorded.load(Ordering::SeqCst), records, "{item:?}");
        }
        assert_eq!(anchors.load(Ordering::SeqCst), 4);
        // The hook of a checkpoint comes last when the log was read right after its commit.
        h.push(&cp(5));
        assert_eq!(h.status().queued, 0);
        h.push(&cp(6));
        wait_until(|| h.delivered() == 5);
        assert_eq!(fake.of(""), [5, 1003, 1004, 6]);
        assert_eq!(fake.of("acme"), [5]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// An item read in one term is sent in that term only: queued as the term ends, or handed
    /// over after it, it is dropped, and what the next term reads is queued again, though the
    /// term before delivered it.
    #[test]
    fn an_owed_item_of_an_ended_term_is_not_sent() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        rt.block_on(l.ensure_ready());
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        sink.gate(crate::cluster::Workers::of(&l));
        let h = sink.handle();
        let first = l.serving().unwrap();
        for t in [None, Some("acme")] {
            assert_eq!(h.push_owed(owed(t, 5), first), Put::Queued);
        }
        wait_until(|| h.delivered() == 2);
        fake.fail.store(true, Ordering::SeqCst);
        for t in [None, Some("acme")] {
            assert_eq!(h.push_owed(owed(t, 6), first), Put::Queued);
        }
        l.set_serving(None);
        l.set_serving(Some(2));
        rt.block_on(l.ensure_ready());
        let next = l.serving().unwrap();
        assert_ne!(first, next);
        for t in [None, Some("acme")] {
            // Read before the term ended, handed over after.
            assert_eq!(h.push_owed(owed(t, 7), first), Put::Held);
            let late = Anchor {
                tenant: t.map(str::to_owned),
                ..anchor(3)
            };
            let late = Shipped::Anchor(ShippedAnchor::new(&late, None));
            assert_eq!(h.push_owed(late, first), Put::Held);
            assert!(h.anchors.lock().pending.is_empty(), "it is in no queue");
            assert_eq!(h.push_owed(owed(t, 5), next), Put::Queued, "{t:?}");
            let mark = owed(t, 7).mark().unwrap();
            assert!(!h.holds(t, &mark, first));
        }
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 4);
        assert_eq!(fake.of(""), [5, 5]);
        assert_eq!(fake.of("acme"), [5, 5]);
        assert_eq!(h.status().queued, 0);
        sink.shutdown(Duration::from_secs(1));
    }

    /// A sink whose deliverers cannot be made while `lanes_fail` is set (set it after the
    /// start, which makes the default chain's).
    fn sink_with_make(
        fake: &Arc<Fake>,
        lanes_fail: &Arc<std::sync::atomic::AtomicBool>,
        max_lag: Duration,
    ) -> CheckpointSink {
        let (fake, fail) = (fake.clone(), lanes_fail.clone());
        CheckpointSink::with_lanes(
            Box::new(FakeRef(fake.clone())),
            Arc::new(move || {
                if fail.load(Ordering::SeqCst) {
                    anyhow::bail!("no client for this test");
                }
                Ok(Box::new(FakeRef(fake.clone())) as Box<dyn Deliver>)
            }),
            limits(16, max_lag),
            None,
            Metrics::new(),
        )
        .unwrap()
    }

    /// A lane whose deliverer cannot be made keeps its chain's items in its own queue, in
    /// order, and never in the default chain's: the default chain is delivered meanwhile, the
    /// lane reads as degraded by its tenant's name, and once a deliverer can be made the lane
    /// delivers what it held, in order.
    #[test]
    fn a_lane_that_cannot_run_keeps_its_items_and_delays_no_other_chain() {
        let fake = Arc::new(Fake::default());
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = sink_with_make(&fake, &fail, Duration::from_millis(50));
        fail.store(true, Ordering::SeqCst);
        let h = sink.handle();
        let of = |t: &str, seq: u64| Checkpoint {
            tenant: Some(t.into()),
            ..cp(seq)
        };
        h.push(&of("acme", 101));
        h.push(&cp(1));
        h.push(&of("acme", 102));
        h.push(&cp(2));
        wait_until(|| fake.of("") == [1, 2]);
        assert!(fake.of("acme").is_empty());
        assert_eq!(
            h.queue.status().queued,
            0,
            "no item of acme's in the default queue"
        );
        wait_until(|| sink.degraded_lanes() == ["acme"]);
        assert!(h.status().degraded);
        h.push(&cp(3));
        wait_until(|| fake.of("") == [1, 2, 3]);
        fail.store(false, Ordering::SeqCst);
        wait_until(|| fake.of("acme").len() == 2);
        assert_eq!(fake.of("acme"), [101, 102]);
        wait_until(|| sink.degraded_lanes().is_empty());
        sink.shutdown(Duration::from_secs(1));
    }

    /// The lanes of a webhook sink share one client on one runtime: chains that deliver one
    /// after another use the connection of the one before, where a client of its own opened
    /// one for each chain.
    #[test]
    fn the_lanes_of_a_sink_share_their_connections() {
        const CHAINS: usize = 20;
        let opened = Arc::new(AtomicUsize::new(0));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let count = opened.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let conn = conn.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || answer_ok(&conn));
            }
        });
        let cfg: SinkSection =
            toml::from_str(&format!("kind = \"webhook\"\nurl = \"{url}\"")).unwrap();
        let sink = CheckpointSink::start(&cfg, None, Metrics::new()).unwrap();
        let h = sink.handle();
        for i in 0..CHAINS {
            let tenant = format!("t{i}");
            h.push(&Checkpoint {
                tenant: Some(tenant.clone()),
                ..cp(7)
            });
            wait_until(|| h.delivered_through_in(Some(&tenant)) == Some(7));
        }
        // A connection is free again a moment after its answer was read, so now and then the
        // next chain opens another one.
        let opened = opened.load(Ordering::SeqCst);
        assert!(
            opened < CHAINS / 2,
            "{opened} connections for {CHAINS} chains"
        );
        assert_eq!(sink.lane_tenants().len(), CHAINS);
        sink.shutdown(Duration::from_secs(1));
    }

    /// The last holder of the lanes' runtime may be a task of the server's own runtime, where
    /// a runtime that waits for its threads must not be dropped.
    #[tokio::test]
    async fn a_sink_with_lanes_can_be_dropped_in_a_task() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let sink = tokio::task::spawn_blocking(move || {
            sink.handle().push(&Checkpoint {
                tenant: Some("acme".into()),
                ..cp(7)
            });
            wait_until(|| fake.of("acme") == [7]);
            // The lane's thread has ended after this and holds the runtime no more.
            sink.shutdown(Duration::from_secs(5));
            sink
        })
        .await
        .unwrap();
        assert!(sink.lanes.runtime.rt.lock().unwrap().is_some());
        assert_eq!(Arc::strong_count(&sink.lanes.runtime), 1);
        drop(sink);
    }

    /// Answer each request on `conn` with 200, until the other side closes it.
    fn answer_ok(conn: &std::net::TcpStream) {
        use std::io::{BufRead, Read};
        let mut r = std::io::BufReader::new(conn);
        loop {
            let (mut line, mut length) = (String::new(), 0);
            loop {
                line.clear();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let l = line.to_ascii_lowercase();
                if let Some(n) = l.strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            r.read_exact(&mut vec![0; length]).unwrap();
            let mut w = conn;
            w.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
        }
    }

    /// At most [`LANE_PLACES`] lanes deliver at once. The others wait, which counts no failure,
    /// and the default chain needs no place. A lane that is stopped while it waits sends
    /// nothing, also when a place comes free later.
    #[test]
    fn the_lanes_deliver_a_bounded_number_at_once() {
        const CHAINS: usize = LANE_PLACES + 20;
        /// Holds each delivery of a tenant's chain until `open`.
        struct Held {
            fake: Arc<Fake>,
            open: tokio::sync::watch::Receiver<bool>,
            now: AtomicUsize,
            most: AtomicUsize,
        }
        #[async_trait]
        impl Deliver for Held {
            async fn deliver(&self, s: &Shipped) -> Result<(), String> {
                if s.tenant().is_some() {
                    let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                    self.most.fetch_max(n, Ordering::SeqCst);
                    let mut open = self.open.clone();
                    open.wait_for(|o| *o).await.unwrap();
                    self.now.fetch_sub(1, Ordering::SeqCst);
                }
                FakeRef(self.fake.clone()).deliver(s).await
            }
        }
        let fake = Arc::new(Fake::default());
        let (open, held) = tokio::sync::watch::channel(false);
        let held = Arc::new(Held {
            fake: fake.clone(),
            open: held,
            now: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        });
        let metrics = Metrics::new();
        let shared: Arc<dyn Deliver> = held.clone();
        let sink = CheckpointSink::with_lanes(
            Box::new(SharedDeliver(shared.clone())),
            Arc::new(move || Ok(Box::new(SharedDeliver(shared.clone())) as Box<dyn Deliver>)),
            limits(16, Duration::from_secs(60)),
            None,
            metrics.clone(),
        )
        .unwrap();
        let h = sink.handle();
        let push = |i: usize| {
            h.push(&Checkpoint {
                tenant: Some(format!("t{i}")),
                ..cp(7)
            });
        };
        (0..LANE_PLACES).for_each(push);
        wait_until(|| held.now.load(Ordering::SeqCst) == LANE_PLACES);
        (LANE_PLACES..CHAINS).for_each(push);
        // The lanes with no place have their item in hand.
        wait_until(|| {
            let set = sink.lanes.lock();
            set.lanes.values().all(|l| {
                l.queue
                    .handle
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .in_flight
                    .is_some()
            })
        });
        h.push(&cp(1));
        wait_until(|| fake.of("") == [1]);
        // One that is stopped while it waits ends at once.
        let stopped = {
            let mut set = sink.lanes.lock();
            let lane = set.lanes.remove(&format!("t{}", CHAINS - 1)).unwrap();
            lane.queue.stop_now();
            lane.queue
        };
        wait_until(|| stopped.thread_ended());
        open.send(true).unwrap();
        wait_until(|| (0..CHAINS - 1).all(|i| fake.of(&format!("t{i}")) == [7]));
        assert!(fake.of(&format!("t{}", CHAINS - 1)).is_empty());
        assert_eq!(held.most.load(Ordering::SeqCst), LANE_PLACES);
        assert!(sink.degraded_lanes().is_empty());
        assert!(
            metrics
                .render()
                .contains("attenuo_audit_sink_failures_total 0"),
            "a wait for a place is no failure"
        );
        sink.shutdown(Duration::from_secs(1));
    }

    /// A lane whose term ends while it waits for its place does not send that term's item, also
    /// when the place comes free later: the leader of the next term ships what is owed.
    #[test]
    fn a_lane_sends_nothing_whose_term_ended_while_it_waited_for_its_place() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        rt.block_on(l.ensure_ready());
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        sink.gate(crate::cluster::Workers::of(&l));
        let h = sink.handle();
        let of = |seq: u64| Checkpoint {
            tenant: Some("acme".into()),
            ..cp(seq)
        };
        let lanes = sink.lanes.runtime.clone();
        let all = u32::try_from(LANE_PLACES).unwrap();
        let taken = lanes.places.try_acquire_many(all).unwrap();
        h.push(&of(1));
        let in_hand = || {
            let set = sink.lanes.lock();
            let st = set.lanes["acme"].queue.handle.shared.state.lock().unwrap();
            st.in_flight.is_some()
        };
        wait_until(in_hand);
        l.set_serving(None);
        wait_until(|| !in_hand());
        drop(taken);
        l.set_serving(Some(1));
        rt.block_on(l.ensure_ready());
        h.push(&of(2));
        wait_until(|| !fake.of("acme").is_empty());
        assert_eq!(fake.of("acme"), [2]);
        wait_until(|| lanes.places.available_permits() == LANE_PLACES);
        sink.shutdown(Duration::from_secs(1));
    }

    /// What a new term owes on a tenant's chain goes before everything the lane holds, oldest
    /// first, as the default queue puts its own; the default chain's owed items stay with
    /// the default queue. What the lane has in that term already, or a later checkpoint of it
    /// covers, is not put there a second time, and an item of another term counts for nothing.
    #[test]
    fn a_new_terms_owed_items_go_before_what_a_lane_holds() {
        let (term, other) = ((2, 1), (1, 0));
        for (held, of_term, want) in [
            (302, other, vec![300, 301, 302]),
            (302, term, vec![302]),
            (301, term, vec![301]),
            (300, term, vec![301, 300]),
        ] {
            let fake = Arc::new(Fake::default());
            let sink = CheckpointSink::with_deliver(
                Box::new(FakeRef(fake.clone())),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            sink.on_new_term(move || {
                vec![
                    owed(Some("acme"), 300),
                    owed(None, 100),
                    owed(Some("acme"), 301),
                ]
            });
            // A lane that holds an item, and is not started meanwhile.
            sink.lanes
                .idle_lane("acme", Instant::now() + Duration::from_secs(3600));
            {
                let set = sink.lanes.lock();
                let lane = &set.lanes["acme"].queue.handle;
                lane.push_in(owed(Some("acme"), held), Some(of_term));
            }
            let default = sink.term.begin_term(term, &|| {});
            assert_eq!(default.len(), 1);
            assert_eq!(default[0].tenant(), None);
            let want: Vec<String> = want
                .iter()
                .map(|n| format!("checkpoint seq {n} of tenant acme"))
                .collect();
            assert_eq!(sink.lanes.queued("acme"), want, "{held} of {of_term:?}");
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// The lane of a tenant no longer served leaves the set and its thread ends; a served
    /// tenant's lane goes on.
    #[test]
    fn the_lane_of_a_tenant_no_longer_served_stops() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |t: &str, seq: u64| Checkpoint {
            tenant: Some(t.into()),
            ..cp(seq)
        };
        h.push(&of("acme", 1));
        h.push(&of("beta", 1));
        wait_until(|| h.delivered() == 2);
        assert_eq!(sink.lanes.running(), ["acme", "beta"]);
        sink.retire_lanes_except(|t| t == "beta");
        assert_eq!(sink.lanes.running(), ["beta"]);
        wait_until(|| sink.lanes.retired() == 0);
        h.push(&of("beta", 2));
        wait_until(|| fake.of("beta") == [1, 2]);
        assert_eq!(dropped(&sink), 0, "it held nothing");
        sink.shutdown(Duration::from_secs(1));
    }

    /// A lane whose thread ended on its own (a panic in a delivery) is started again at its
    /// chain's next item.
    #[test]
    fn a_lane_whose_thread_ended_on_its_own_is_started_again() {
        struct PanicsOnce(Arc<Fake>, std::sync::atomic::AtomicBool);
        #[async_trait]
        impl Deliver for PanicsOnce {
            async fn deliver(&self, s: &Shipped) -> Result<(), String> {
                if !self.1.swap(true, Ordering::SeqCst) && s.tenant().is_some() {
                    panic!("a delivery that panics, for this test");
                }
                FakeRef(self.0.clone()).deliver(s).await
            }
        }
        let fake = Arc::new(Fake::default());
        let shared: Arc<dyn Deliver> = Arc::new(PanicsOnce(
            fake.clone(),
            std::sync::atomic::AtomicBool::new(false),
        ));
        let sink = CheckpointSink::with_lanes(
            Box::new(SharedDeliver(shared.clone())),
            Arc::new(move || Ok(Box::new(SharedDeliver(shared.clone())) as Box<dyn Deliver>)),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |seq: u64| Checkpoint {
            tenant: Some("acme".into()),
            ..cp(seq)
        };
        h.push(&of(1));
        wait_until(|| {
            let set = sink.lanes.lock();
            set.lanes.get("acme").is_some_and(|l| l.queue.ended())
        });
        h.push(&of(2));
        wait_until(|| fake.of("acme") == [2]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// The lane of a tenant no longer served that never had a thread counts what it held as
    /// dropped, rather than losing it unsaid.
    #[test]
    fn a_retired_lane_that_never_started_counts_what_it_drops() {
        let fake = Arc::new(Fake::default());
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = sink_with_make(&fake, &fail, Duration::from_secs(60));
        let of = |seq: u64| {
            Shipped::Checkpoint(ShippedCheckpoint::new(
                &Checkpoint {
                    tenant: Some("acme".into()),
                    ..cp(seq)
                },
                None,
            ))
        };
        sink.lanes
            .idle_lane("acme", Instant::now() + Duration::from_secs(3600));
        sink.lanes.push("acme", of(1));
        sink.lanes.push("acme", of(2));
        sink.retire_lanes_except(|_| false);
        assert!(sink.lanes.running().is_empty());
        assert_eq!(sink.lanes.retired(), 0);
        let text = sink.lanes.metrics.render();
        assert!(
            text.contains("attenuo_audit_sink_dropped_total 2\n"),
            "{text}"
        );
        sink.shutdown(Duration::from_secs(1));
    }

    /// A lane of `acme` that holds the checkpoints `seqs`, with the first of them in hand.
    fn a_lane_that_holds(sink: &CheckpointSink, seqs: std::ops::RangeInclusive<u64>) {
        let h = sink.handle();
        for seq in seqs {
            h.push(&Checkpoint {
                tenant: Some("acme".into()),
                ..cp(seq)
            });
            wait_until(|| {
                let set = sink.lanes.lock();
                let st = set.lanes["acme"].queue.handle.shared.state.lock().unwrap();
                st.in_flight.is_some()
            });
        }
    }

    /// The tenant `acme` is no longer served, and the grace of its lane is over at once.
    fn retired_and_its_grace_over(sink: &CheckpointSink) {
        sink.retire_lanes_except(|_| false);
        assert!(sink.lanes.running().is_empty());
        for q in &sink.lanes.lock().retired {
            q.stop_now();
        }
        wait_until(|| sink.lanes.retired() == 0);
    }

    /// Where a test's log lines go, of every thread.
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn dropped(sink: &CheckpointSink) -> u64 {
        let text = sink.lanes.metrics.render();
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix("attenuo_audit_sink_dropped_total "));
        line.unwrap().parse().unwrap()
    }

    /// The lane of a tenant no longer served that ends while it waits for a place counts what
    /// it held as dropped, the item in hand too, and sends none of it later.
    #[test]
    fn a_retired_lane_that_ends_waiting_for_its_place_counts_what_it_drops() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let lanes = sink.lanes.runtime.clone();
        let all = u32::try_from(LANE_PLACES).unwrap();
        let taken = lanes.places.try_acquire_many(all).unwrap();
        a_lane_that_holds(&sink, 1..=3);
        assert_eq!(dropped(&sink), 0);
        retired_and_its_grace_over(&sink);
        assert_eq!(dropped(&sink), 3);
        drop(taken);
        assert_eq!(lanes.places.available_permits(), LANE_PLACES);
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 0);
        sink.shutdown(Duration::from_secs(1));
    }

    /// The lane of a tenant no longer served that ends in the wait after a failed delivery
    /// counts what it held as dropped, the item in hand too.
    #[test]
    fn a_retired_lane_that_ends_in_its_backoff_counts_what_it_drops() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let hour = Duration::from_secs(3600);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            SinkLimits {
                backoff: Backoff {
                    initial: hour,
                    max: hour,
                },
                ..limits(16, hour)
            },
            None,
            Metrics::new(),
        )
        .unwrap();
        a_lane_that_holds(&sink, 1..=2);
        // A prune's anchor counts too, though a full queue never drops one.
        sink.handle().push_anchor(&Anchor {
            tenant: Some("acme".into()),
            ..anchor(20)
        });
        wait_until(|| {
            let set = sink.lanes.lock();
            set.lanes["acme"].queue.status().last_error.is_some()
        });
        assert_eq!(dropped(&sink), 0);
        retired_and_its_grace_over(&sink);
        assert_eq!(dropped(&sink), 3);
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 1);
        sink.shutdown(Duration::from_secs(1));
    }

    /// The thread of a lane can end on its own, by a panic in a delivery, before the tenant is
    /// no longer served or after it. Both count what the lane held, once.
    #[test]
    fn a_retired_lane_whose_thread_panics_counts_what_it_drops() {
        /// Panics once `go` is set.
        struct PanicsWhen(tokio::sync::watch::Receiver<bool>);
        #[async_trait]
        impl Deliver for PanicsWhen {
            async fn deliver(&self, _: &Shipped) -> Result<(), String> {
                self.0.clone().wait_for(|go| *go).await.unwrap();
                panic!("a delivery that panics, for this test");
            }
        }
        for retired_first in [true, false] {
            let (go, wait) = tokio::sync::watch::channel(false);
            let sink = CheckpointSink::with_lanes(
                Box::new(PanicsWhen(wait.clone())),
                Arc::new(move || Ok(Box::new(PanicsWhen(wait.clone())) as Box<dyn Deliver>)),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            a_lane_that_holds(&sink, 1..=3);
            if retired_first {
                sink.retire_lanes_except(|_| false);
                assert_eq!(sink.lanes.retired(), 1);
                go.send(true).unwrap();
            } else {
                go.send(true).unwrap();
                wait_until(|| sink.lanes.lock().lanes["acme"].queue.ended());
                assert_eq!(dropped(&sink), 0, "it is started again with what it holds");
                sink.retire_lanes_except(|_| false);
            }
            wait_until(|| sink.lanes.retired() == 0);
            assert_eq!(dropped(&sink), 3, "retired first: {retired_first}");
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// What a lane held in the term its tenant stopped being served in counts as dropped, also
    /// when that term ends before the lane does, and when the node leads again meanwhile: no
    /// node sends it. An item of a term that was over before is not counted.
    #[test]
    fn a_retired_lane_counts_the_items_of_the_term_it_was_retired_in() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (before, after, want) in [
            (None, None, 3),
            (None, Some(None), 3),
            (None, Some(Some(2)), 3),
            (Some(None), None, 0),
            (Some(Some(2)), None, 0),
        ] {
            let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
            rt.block_on(l.ensure_ready());
            let serve = |term: Option<Option<u64>>| {
                if let Some(term) = term {
                    l.set_serving(term);
                    rt.block_on(l.ensure_ready());
                }
            };
            let fake = Arc::new(Fake::default());
            let sink = CheckpointSink::with_deliver(
                Box::new(FakeRef(fake.clone())),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            sink.gate(crate::cluster::Workers::of(&l));
            let lanes = sink.lanes.runtime.clone();
            let all = u32::try_from(LANE_PLACES).unwrap();
            let taken = lanes.places.try_acquire_many(all).unwrap();
            a_lane_that_holds(&sink, 1..=3);
            serve(before);
            sink.retire_lanes_except(|_| false);
            serve(after);
            if after.is_none() && before.is_none() {
                assert_eq!(dropped(&sink), 0);
                sink.lanes.lock().retired[0].stop_now();
            }
            // A lane whose term is over ends with no wait for its grace.
            wait_until(|| sink.lanes.retired() == 0);
            assert_eq!(dropped(&sink), want, "{before:?} {after:?}");
            drop(taken);
            assert_eq!(fake.attempts.load(Ordering::SeqCst), 0);
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// Its first delivery waits for `go`, and then fails if `fails`.
    struct FirstWaits {
        fake: Arc<Fake>,
        go: tokio::sync::watch::Receiver<bool>,
        fails: bool,
    }

    #[async_trait]
    impl Deliver for FirstWaits {
        async fn deliver(&self, s: &Shipped) -> Result<(), String> {
            if self.fake.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                self.go.clone().wait_for(|go| *go).await.unwrap();
                if self.fails {
                    return Err("down".into());
                }
            }
            FakeRef(self.fake.clone()).deliver(s).await
        }
    }

    /// A request is in flight when the term changes. A lane retired in the new term goes on
    /// after it, and delivers what was queued in that term. A lane retired in the old one ends
    /// after it, and what was queued in the old term counts as dropped, though the node serves
    /// again.
    #[test]
    fn a_retired_lane_delivers_in_the_term_it_was_retired_in_only() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for retired_in_the_new_term in [true, false] {
            let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
            rt.block_on(l.ensure_ready());
            let fake = Arc::new(Fake::default());
            let (go, wait) = tokio::sync::watch::channel(false);
            let of = fake.clone();
            let sink = CheckpointSink::with_lanes(
                Box::new(FakeRef(fake.clone())),
                Arc::new(move || {
                    Ok(Box::new(FirstWaits {
                        fake: of.clone(),
                        go: wait.clone(),
                        fails: retired_in_the_new_term,
                    }) as Box<dyn Deliver>)
                }),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            sink.gate(crate::cluster::Workers::of(&l));
            a_lane_that_holds(&sink, 1..=1);
            wait_until(|| fake.attempts.load(Ordering::SeqCst) == 1);
            let next_term = || {
                l.set_serving(Some(2));
                rt.block_on(l.ensure_ready());
            };
            if retired_in_the_new_term {
                next_term();
                a_lane_that_holds(&sink, 2..=3);
                sink.retire_lanes_except(|_| false);
            } else {
                a_lane_that_holds(&sink, 2..=3);
                sink.retire_lanes_except(|_| false);
                next_term();
            }
            go.send(true).unwrap();
            wait_until(|| sink.lanes.retired() == 0);
            if retired_in_the_new_term {
                assert_eq!(fake.of("acme"), [2, 3]);
                assert_eq!(dropped(&sink), 0);
            } else {
                assert_eq!(fake.of("acme"), [1]);
                assert_eq!(dropped(&sink), 2);
            }
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// A retired lane whose thread has done its last work is not taken back, though the thread
    /// is not gone yet: the tenant's next item starts a new lane.
    #[test]
    fn a_retired_lane_whose_thread_is_ending_is_not_taken_back() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        a_lane_that_holds(&sink, 1..=1);
        sink.retire_lanes_except(|_| false);
        {
            let set = sink.lanes.lock();
            let shared = &set.retired[0].handle.shared;
            shared.state.lock().unwrap().running = false;
        }
        a_lane_that_holds(&sink, 2..=2);
        assert_eq!(sink.lanes.retired(), 1);
        assert_eq!(sink.lanes.running(), ["acme"]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// The line that says what a retired lane dropped names its tenant and the number, also
    /// where spans are not logged.
    #[test]
    fn the_line_of_what_a_retired_lane_dropped_names_the_tenant() {
        for started in [true, false] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || Lines(writer.clone()))
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                let fake = Arc::new(Fake::default());
                let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let sink = sink_with_make(&fake, &fail, Duration::from_secs(60));
                if started {
                    fail.store(true, Ordering::SeqCst);
                    a_lane_that_holds(&sink, 1..=2);
                } else {
                    let later = Instant::now() + Duration::from_secs(3600);
                    sink.lanes.idle_lane("acme", later);
                    for seq in 1..=2 {
                        sink.lanes.push("acme", owed(Some("acme"), seq));
                    }
                }
                retired_and_its_grace_over(&sink);
                sink.shutdown(Duration::from_secs(1));
            });
            let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
            let told: Vec<&str> = log.lines().filter(|l| l.contains("is dropped")).collect();
            assert_eq!(told.len(), 1, "{log}");
            assert!(told[0].contains("tenant=\"acme\" dropped=2"), "{log}");
        }
    }

    /// The lanes that have not ended by the end of a shutdown's grace are told in one line, with
    /// their number.
    #[test]
    fn a_shutdown_tells_in_one_line_how_many_lanes_it_did_not_wait_for() {
        /// Delivers nothing until `open`.
        struct Held(tokio::sync::watch::Receiver<bool>);
        #[async_trait]
        impl Deliver for Held {
            async fn deliver(&self, _: &Shipped) -> Result<(), String> {
                let _ = self.0.clone().wait_for(|open| *open).await;
                Ok(())
            }
        }
        let (open, held) = tokio::sync::watch::channel(false);
        let sink = CheckpointSink::with_lanes(
            Box::new(Held(held.clone())),
            Arc::new(move || Ok(Box::new(Held(held.clone())) as Box<dyn Deliver>)),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        for tenant in ["acme", "beta", "gamma"] {
            sink.handle().push(&Checkpoint {
                tenant: Some(tenant.into()),
                ..cp(1)
            });
        }
        wait_until(|| {
            let set = sink.lanes.lock();
            let in_hand = |l: &Lane| {
                let st = l.queue.handle.shared.state.lock().unwrap();
                st.in_flight.is_some()
            };
            set.lanes.values().all(in_hand)
        });
        let ((), log) = crate::tenancy::platform::platform_tests::logged(|| {
            sink.shutdown(Duration::from_millis(50));
        });
        let told: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("lanes had not ended"))
            .collect();
        assert_eq!(told.len(), 1, "{log}");
        assert!(told[0].contains("lanes=3"), "{log}");
        open.send(true).unwrap();
    }

    /// A tenant served again while its retired lane still delivers gets that lane back, not a
    /// second one: one thread delivers its chain, in order, each item once.
    #[test]
    fn a_tenant_served_again_within_the_grace_gets_its_lane_back() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let of = |seq: u64| Checkpoint {
            tenant: Some("acme".into()),
            ..cp(seq)
        };
        fake.fail.store(true, Ordering::SeqCst);
        h.push(&of(1));
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        sink.retire_lanes_except(|_| false);
        assert_eq!(
            sink.lanes.retired(),
            1,
            "it delivers what it holds for a while"
        );
        h.push(&of(2));
        assert_eq!(sink.lanes.retired(), 0, "taken back");
        assert_eq!(sink.lanes.running(), ["acme"]);
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| fake.of("acme").len() >= 2);
        assert_eq!(fake.of("acme"), [1, 2]);
        {
            let set = sink.lanes.lock();
            let st = set.lanes["acme"].queue.handle.shared.state.lock().unwrap();
            assert!(!st.retired, "its items are no longer dropped at its end");
        }
        assert_eq!(dropped(&sink), 0);
        sink.shutdown(Duration::from_secs(1));
    }

    /// A lane's thread starts at a push of its chain or a retry of the lanes, never at a
    /// status read; one whose deliverer panics on every item is started again after a wait
    /// that grows, not at every push.
    #[test]
    fn a_lane_that_keeps_ending_is_started_again_only_after_a_wait() {
        struct Panics;
        #[async_trait]
        impl Deliver for Panics {
            async fn deliver(&self, _: &Shipped) -> Result<(), String> {
                panic!("a delivery that panics, for this test");
            }
        }
        let made = Arc::new(AtomicUsize::new(0));
        let count = made.clone();
        let mut lim = limits(16, Duration::from_secs(60));
        lim.backoff = Backoff {
            initial: Duration::from_secs(3600),
            max: Duration::from_secs(3600),
        };
        let sink = CheckpointSink::with_lanes(
            Box::new(Panics),
            Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(Panics) as Box<dyn Deliver>)
            }),
            lim,
            None,
            Metrics::new(),
        )
        .unwrap();
        let lane_made = || made.load(Ordering::SeqCst);
        let of = |seq: u64| {
            Shipped::Checkpoint(ShippedCheckpoint::new(
                &Checkpoint {
                    tenant: Some("acme".into()),
                    ..cp(seq)
                },
                None,
            ))
        };
        let started = |sink: &CheckpointSink| {
            sink.lanes
                .lock()
                .lanes
                .get("acme")
                .is_some_and(|l| l.queue.started())
        };
        // A lane whose wait is over, with an item: a status read does not start it.
        sink.lanes.idle_lane("acme", Instant::now());
        sink.lanes.push("acme", of(1));
        assert!(started(&sink), "a push starts it");
        let ended = |sink: &CheckpointSink| {
            sink.lanes
                .lock()
                .lanes
                .get("acme")
                .is_some_and(|l| l.queue.ended())
        };
        wait_until(|| ended(&sink));
        assert_eq!(lane_made(), 1);
        // Ended on its own: started again at once the first time.
        sink.lanes.push("acme", of(2));
        wait_until(|| lane_made() == 2 && ended(&sink));
        // Then not before its wait: neither pushes, nor status reads, nor a retry.
        for seq in 3..8 {
            sink.lanes.push("acme", of(seq));
            let _ = sink.degraded_lanes();
            sink.retry_lanes();
        }
        assert_eq!(lane_made(), 2);
        assert!(ended(&sink));
        sink.shutdown(Duration::from_secs(1));
    }

    /// A status read starts no lane; a retry of the lanes does.
    #[test]
    fn a_status_read_starts_no_lane() {
        let fake = Arc::new(Fake::default());
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = sink_with_make(&fake, &fail, Duration::from_secs(60));
        let item = Shipped::Checkpoint(ShippedCheckpoint::new(
            &Checkpoint {
                tenant: Some("acme".into()),
                ..cp(1)
            },
            None,
        ));
        sink.lanes
            .idle_lane("acme", Instant::now() + Duration::from_secs(3600));
        sink.lanes.push("acme", item);
        sink.lanes.idle_lane("acme", Instant::now());
        let started = |sink: &CheckpointSink| {
            sink.lanes
                .lock()
                .lanes
                .get("acme")
                .is_some_and(|l| l.queue.started())
        };
        let _ = sink.degraded_lanes();
        let _ = sink.status();
        assert!(!started(&sink), "a status read started the lane");
        sink.retry_lanes();
        assert!(started(&sink));
        wait_until(|| fake.of("acme") == [1]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// Each line a lane's delivery thread logs names its tenant (`tenant=acme`), the default
    /// chain's none.
    #[test]
    fn a_lanes_log_lines_name_its_tenant() {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let fake = Arc::new(Fake::default());
        *fake.fail_tenant.lock().unwrap() = Some("acme".into());
        tracing::subscriber::with_default(sub, || {
            let sink = CheckpointSink::with_deliver(
                Box::new(FakeRef(fake.clone())),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            let h = sink.handle();
            h.push(&Checkpoint {
                tenant: Some("acme".into()),
                ..cp(7)
            });
            wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 2);
            sink.shutdown(Duration::from_millis(100));
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let failed: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("delivery failed; retrying"))
            .collect();
        assert!(!failed.is_empty(), "{text}");
        assert!(failed.iter().all(|l| l.contains("tenant=acme")), "{text}");
    }

    /// Plan PR 5, part 5c: a tenant's items go under a place of their own: the S3 prefix
    /// `<prefix><tenant>/`, the file `<dir>/<tenant>/<name>`; the default chain's are where
    /// they were.
    #[test]
    fn a_tenants_items_go_to_a_place_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ckpt.jsonl");
        let d = FileDeliver::new(path.clone()).unwrap();
        assert_eq!(d.path_for(None), path);
        assert_eq!(
            d.path_for(Some("acme")),
            dir.path().join("acme").join("ckpt.jsonl")
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mine = Checkpoint {
            tenant: Some("acme".into()),
            ..cp(5)
        };
        for c in [cp(4), mine.clone()] {
            rt.block_on(d.deliver(&Shipped::Checkpoint(ShippedCheckpoint::new(&c, None))))
                .unwrap();
        }
        let default =
            attenuo_audit::parse_shipped(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            default.iter().map(|c| c.checkpoint.seq).collect::<Vec<_>>(),
            [4]
        );
        let acme = attenuo_audit::parse_shipped(
            &std::fs::read_to_string(d.path_for(Some("acme"))).unwrap(),
        )
        .unwrap();
        assert_eq!(acme.len(), 1);
        assert_eq!(acme[0].checkpoint, mine);
        let s3 = S3Deliver::new(
            "http://127.0.0.1:9000".into(),
            "b".into(),
            "us-east-1".into(),
            "p/".into(),
            example_creds(),
            Duration::from_secs(1),
            &[],
        )
        .unwrap();
        assert!(s3
            .key(&Shipped::Checkpoint(ShippedCheckpoint::new(&cp(5), None)))
            .starts_with("p/00000000000000000005-"));
        assert!(s3
            .key(&Shipped::Checkpoint(ShippedCheckpoint::new(&mine, None)))
            .starts_with("p/acme/00000000000000000005-"));
        let tenant_anchor = Anchor {
            tenant: Some("acme".into()),
            ..anchor(20)
        };
        assert!(s3
            .key(&Shipped::Anchor(ShippedAnchor::new(&tenant_anchor, None)))
            .starts_with("p/acme/anchor-00000000000000000020-"));
    }

    /// An anchor this process delivered is not queued again: a repeated prune that read
    /// "not shipped" just before the delivery was recorded, or the prune's own hook after a
    /// repeat queued the anchor first, would otherwise ship it twice.
    #[test]
    fn a_delivered_anchor_is_not_queued_again() {
        let fake = Arc::new(Fake::default());
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(8, Duration::from_secs(3600)),
            None,
            Metrics::new(),
        )
        .unwrap();
        // When the hook runs (the audit log records `shipped_at`), a push is already
        // refused: there is no moment at which the anchor is neither pending nor delivered.
        let probe = sink.handle();
        let pushed_in_hook: Arc<Mutex<Vec<bool>>> = Arc::default();
        let seen = pushed_in_hook.clone();
        sink.on_anchor_delivered(move |a| seen.lock().unwrap().push(probe.push_anchor(a)));
        let h = sink.handle();
        assert!(h.push_anchor(&anchor(20)));
        wait_until(|| pushed_in_hook.lock().unwrap().len() == 1);
        assert_eq!(*pushed_in_hook.lock().unwrap(), vec![false]);
        assert!(!sink.anchor_pending(20));
        assert!(!h.push_anchor(&anchor(20)), "delivered by this process");
        // Another boundary is another anchor.
        assert!(h.push_anchor(&anchor(30)));
        wait_until(|| h.delivered() == 2);
        assert_eq!(*fake.got.lock().unwrap(), vec![1020, 1030]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// An anchor is never dropped from a full queue: the oldest checkpoint goes instead, and
    /// with only anchors queued the queue grows past its capacity. Delivery is told to the
    /// hook, and an anchor queued and not yet delivered is not queued twice.
    #[test]
    fn a_full_queue_keeps_the_anchor() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let metrics = Metrics::new();
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(2, Duration::from_secs(3600)),
            None,
            metrics.clone(),
        )
        .unwrap();
        let delivered: Arc<Mutex<Vec<u64>>> = Arc::default();
        let seen = delivered.clone();
        sink.on_anchor_delivered(move |a| seen.lock().unwrap().push(a.through_seq));
        let h = sink.handle();
        h.push(&cp(1));
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        // Seq 1 is in flight; the anchor is the oldest queued, then 2..=5 come.
        assert!(h.push_anchor(&anchor(20)));
        assert!(!h.push_anchor(&anchor(20)), "queued already");
        assert!(sink.anchor_pending(20));
        for s in 2..=5 {
            h.push(&cp(s));
        }
        assert_eq!(h.status().queued, 2);
        // Checkpoints 2, 3 and 4 were dropped; 5 goes for the next anchor, and with only
        // anchors queued the queue grows past its capacity rather than dropping one.
        assert!(h.push_anchor(&anchor(30)));
        assert!(h.push_anchor(&anchor(40)));
        assert_eq!(h.status().queued, 3);
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 4);
        assert_eq!(*fake.got.lock().unwrap(), vec![1, 1020, 1030, 1040]);
        assert_eq!(*delivered.lock().unwrap(), vec![20, 30, 40]);
        assert!(!sink.anchor_pending(20));
        // Delivered: it is not queued again.
        assert!(!h.push_anchor(&anchor(20)));
        assert!(metrics
            .render()
            .contains("attenuo_audit_sink_dropped_total 4\n"));
        sink.shutdown(Duration::from_secs(1));
    }

    /// The anchor of a prune through 20, whose record is at 36, and a checkpoint, of the chain
    /// of `tenant` (`None`: the default chain).
    fn anchor_of(tenant: Option<&str>) -> Anchor {
        Anchor {
            tenant: tenant.map(str::to_owned),
            ..anchor(20)
        }
    }

    fn cp_of(tenant: Option<&str>, seq: u64) -> Checkpoint {
        Checkpoint {
            tenant: tenant.map(str::to_owned),
            ..cp(seq)
        }
    }

    /// A prune's own hook returns only when its anchor is in the queue, also when another push of
    /// that anchor, read from the log, marked it as pending first. So the checkpoint of the
    /// prune's record, which the signer hands over after that hook, goes behind it.
    #[test]
    fn a_prunes_hook_returns_only_when_its_anchor_is_queued() {
        for tenant in [None, Some("acme")] {
            for from_the_job in [true, false] {
                let fake = Arc::new(Fake::default());
                let sink = CheckpointSink::with_deliver(
                    Box::new(FakeRef(fake.clone())),
                    limits(16, Duration::from_secs(60)),
                    None,
                    Metrics::new(),
                )
                .unwrap();
                let (h, a) = (sink.handle(), anchor_of(tenant));
                let (hooks, sent, of) = (h.clone(), fake.clone(), tenant.map(str::to_owned));
                let prune: Arc<Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::default();
                let started = prune.clone();
                // The first push has marked the anchor and not queued it: the prune's hook runs,
                // then the signer's.
                *h.anchors.marked.lock().unwrap() = Some(Box::new(move |a| {
                    let (hooks, a, of) = (hooks.clone(), a.clone(), of.clone());
                    let after = cp_of(of.as_deref(), a.prune_seq);
                    *started.lock().unwrap() = Some(std::thread::spawn(move || {
                        assert!(!hooks.push_anchor(&a), "queued twice");
                        hooks.push(&after);
                    }));
                    // Long enough for a hook that does not wait to have its checkpoint sent.
                    // One that waits is still waiting then.
                    let end = Instant::now() + Duration::from_millis(500);
                    while sent.got.lock().unwrap().is_empty() && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }));
                if from_the_job {
                    let item = Shipped::Anchor(ShippedAnchor::new(&a, None));
                    assert_eq!(h.push_owed(item, (1, 0)), Put::Queued);
                } else {
                    assert!(h.push_anchor(&a));
                }
                prune.lock().unwrap().take().unwrap().join().unwrap();
                wait_until(|| h.delivered() == 2);
                assert_eq!(
                    fake.of(tenant.unwrap_or_default()),
                    [1020, 36],
                    "{tenant:?}, from the job: {from_the_job}"
                );
                sink.shutdown(Duration::from_secs(1));
            }
        }
    }

    /// An anchor goes before the queued checkpoints at or past its prune's record and the
    /// anchors of later prunes, behind everything else; and what a new term puts first goes
    /// behind an anchor of an earlier prune that is queued already.
    #[test]
    fn an_anchor_is_queued_before_the_checkpoints_past_its_prune() {
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(Arc::default())),
            limits(16, Duration::from_secs(60)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        let acme = Some("acme");
        let later = Anchor {
            tenant: acme.map(str::to_owned),
            ..anchor(30)
        };
        let idle = |sink: &CheckpointSink, tenant: &str| {
            let never = Instant::now() + Duration::from_secs(3600);
            sink.lanes.idle_lane(tenant, never);
        };
        idle(&sink, "acme");
        h.push(&cp_of(acme, 35));
        h.push_anchor(&later);
        h.push(&cp_of(acme, 47));
        h.push_anchor(&anchor_of(acme));
        let of_acme = |items: &[&str]| -> Vec<String> {
            let named = items.iter().map(|i| format!("{i} of tenant acme"));
            named.collect()
        };
        let want = of_acme(&[
            "checkpoint seq 35",
            "anchor through seq 20",
            "anchor through seq 30",
            "checkpoint seq 47",
        ]);
        assert_eq!(sink.lanes.queued("acme"), want);

        idle(&sink, "beta");
        let beta = Some("beta");
        h.push(&cp_of(beta, 20));
        h.push_anchor(&anchor_of(beta));
        let first = vec![owed(beta, 36)];
        let set = sink.lanes.lock();
        set.lanes["beta"].queue.handle.push_front_in(first, None);
        drop(set);
        let queued = sink.lanes.queued("beta");
        let place = |what: &str| queued.iter().position(|q| q.starts_with(what)).unwrap();
        assert!(place("anchor") < place("checkpoint seq 36"), "{queued:?}");
    }

    /// The thread of a tenant's lane queues the anchors the log does not know as delivered
    /// before it delivers what the signer queued: at its start, in a term, and when it is
    /// started again after a panic. One that this process delivered is not sent again.
    #[test]
    fn a_lane_begins_with_the_anchors_its_log_holds() {
        for gated in [false, true] {
            struct PanicsOnAnchor(Arc<Fake>, std::sync::atomic::AtomicBool);
            #[async_trait]
            impl Deliver for PanicsOnAnchor {
                async fn deliver(&self, s: &Shipped) -> Result<(), String> {
                    if self.1.swap(false, Ordering::SeqCst) {
                        panic!("a delivery that panics, for this test");
                    }
                    FakeRef(self.0.clone()).deliver(s).await
                }
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
            rt.block_on(l.ensure_ready());
            let fake = Arc::new(Fake::default());
            let deliver = Arc::new(PanicsOnAnchor(fake.clone(), false.into()));
            let shared: Arc<dyn Deliver> = deliver.clone();
            let sink = CheckpointSink::with_deliver(
                Box::new(SharedDeliver(shared)),
                limits(16, Duration::from_secs(60)),
                None,
                Metrics::new(),
            )
            .unwrap();
            sink.on_lane_start(|of| of.iter().map(|t| Ok(vec![anchor_of(Some(t))])).collect());
            if gated {
                sink.gate(crate::cluster::Workers::of(&l));
            }
            let h = sink.handle();
            for seq in [35, 36] {
                sink.lanes
                    .idle_lane("acme", Instant::now() + Duration::from_secs(3600));
                h.push(&cp_of(Some("acme"), seq));
            }
            sink.lanes.idle_lane("acme", Instant::now());
            sink.retry_lanes();
            wait_until(|| h.delivered() == 3);
            assert_eq!(fake.of("acme"), [35, 1020, 36], "gated: {gated}");

            // A lane started again after it was dropped: the anchor was delivered.
            sink.retire_lanes_except(|_| false);
            wait_until(|| sink.lanes.retired() == 0);
            h.push(&cp_of(Some("acme"), 37));
            wait_until(|| fake.of("acme").len() == 4);
            assert_eq!(fake.of("acme"), [35, 1020, 36, 37], "gated: {gated}");

            // The thread ends with the anchor in hand.
            deliver.1.store(true, Ordering::SeqCst);
            h.push_anchor(&anchor_of(Some("beta")));
            wait_until(|| {
                let set = sink.lanes.lock();
                set.lanes.get("beta").is_some_and(|l| l.queue.ended())
            });
            h.push(&cp_of(Some("beta"), 36));
            wait_until(|| fake.of("beta").len() == 2);
            assert_eq!(fake.of("beta"), [1020, 36], "gated: {gated}");
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// A sink over `fake` with these retry delays, whose lanes read with `read`.
    fn sink_that_reads(
        fake: &Arc<Fake>,
        backoff: Duration,
        read: impl Fn(&[String]) -> Vec<AnchorsOwed> + Send + Sync + 'static,
    ) -> CheckpointSink {
        let mut limits = limits(16, Duration::from_secs(60));
        limits.backoff = Backoff {
            initial: backoff,
            max: backoff,
        };
        let deliver = Box::new(FakeRef(fake.clone()));
        let sink = CheckpointSink::with_deliver(deliver, limits, None, Metrics::new()).unwrap();
        sink.on_lane_start(read);
        sink
    }

    /// Whether the lane of `tenant` still has a thread.
    fn lane_runs(sink: &CheckpointSink, tenant: &str) -> bool {
        let set = sink.lanes.lock();
        let of = |q: &Queue<Shipped>| {
            q.tenant.as_deref() == Some(tenant) && q.handle.shared.state.lock().unwrap().running
        };
        set.lanes
            .values()
            .map(|l| &l.queue)
            .chain(&set.retired)
            .any(of)
    }

    /// A lane whose read fails delivers nothing and reads again, and the anchor still goes
    /// first. The failed read of one chain is that chain's alone.
    #[test]
    fn a_lane_whose_read_failed_reads_again_before_it_delivers() {
        for gated in [false, true] {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
            rt.block_on(l.ensure_ready());
            let fake = Arc::new(Fake::default());
            let (reads, before) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let sink = sink_that_reads(&fake, Duration::from_millis(20), {
                let (reads, before, fake) = (reads.clone(), before.clone(), fake.clone());
                move |of| {
                    of.iter()
                        .map(|t| {
                            if t != "acme" {
                                return Ok(Vec::new());
                            }
                            before.fetch_add(fake.of("acme").len(), Ordering::SeqCst);
                            match reads.fetch_add(1, Ordering::SeqCst) {
                                0 | 1 => Err("the database is away".into()),
                                _ => Ok(vec![anchor_of(Some(t))]),
                            }
                        })
                        .collect()
                }
            });
            if gated {
                sink.gate(crate::cluster::Workers::of(&l));
            }
            let h = sink.handle();
            h.push(&cp_of(Some("acme"), 36));
            h.push(&cp_of(Some("beta"), 5));
            wait_until(|| fake.of("beta") == [5]);
            wait_until(|| fake.of("acme").len() == 2);
            assert_eq!(fake.of("acme"), [1020, 36], "gated: {gated}");
            assert_eq!(reads.load(Ordering::SeqCst), 3, "gated: {gated}");
            assert_eq!(before.load(Ordering::SeqCst), 0, "delivered before a read");
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// Lanes that start at the same time never read at the same time: here two reads at once
    /// fail, as two calls for one store connection may. The lanes that wait share the next read,
    /// and every chain's anchor goes first.
    #[test]
    fn many_lanes_at_once_read_one_at_a_time_and_share_the_reads() {
        const LANES: usize = 600;
        let fake = Arc::new(Fake::default());
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (wait, reading) = (Mutex::new(wait), std::sync::atomic::AtomicBool::new(false));
        let reads = Arc::new(Mutex::new(Vec::new()));
        let sink = sink_that_reads(&fake, Duration::from_millis(1), {
            let reads = reads.clone();
            move |of| {
                if reading.swap(true, Ordering::SeqCst) {
                    reads.lock().unwrap().push(Err(of.len()));
                    return of.iter().map(|_| Err("no connection".into())).collect();
                }
                // The first read lasts until the test has every other lane waiting.
                let first = reads.lock().unwrap().is_empty();
                reads.lock().unwrap().push(Ok(of.len()));
                if first {
                    let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(20));
                }
                reading.store(false, Ordering::SeqCst);
                of.iter().map(|t| Ok(vec![anchor_of(Some(t))])).collect()
            }
        });
        let h = sink.handle();
        let names: Vec<String> = (0..LANES).map(|i| format!("t{i}")).collect();
        h.push(&cp_of(Some(&names[0]), 36));
        wait_until(|| !reads.lock().unwrap().is_empty());
        for t in &names[1..] {
            h.push(&cp_of(Some(t), 36));
        }
        wait_until(|| {
            let waiting = sink.lanes.reads.lock().waiting.len();
            waiting == LANES - 1 || reads.lock().unwrap().len() > 1
        });
        go.send(()).unwrap();
        wait_until(|| names.iter().all(|t| fake.of(t).len() == 2));
        for t in &names {
            assert_eq!(fake.of(t), [1020, 36], "{t}");
        }
        let left = LANES - 1 - 2 * LANES_PER_READ;
        let want = [1, LANES_PER_READ, LANES_PER_READ, left].map(Ok);
        assert_eq!(*reads.lock().unwrap(), want);
        sink.shutdown(Duration::from_secs(5));
    }

    /// A read that panics gives the lanes that shared it a failed read, and they read again.
    #[test]
    fn a_read_that_panics_does_not_leave_the_other_lanes_waiting() {
        let fake = Arc::new(Fake::default());
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (wait, reads) = (Mutex::new(wait), Arc::new(AtomicUsize::new(0)));
        let sink = sink_that_reads(&fake, Duration::from_millis(1), {
            let reads = reads.clone();
            move |of| {
                match reads.fetch_add(1, Ordering::SeqCst) {
                    0 => drop(wait.lock().unwrap().recv_timeout(Duration::from_secs(20))),
                    1 => panic!("a read that panics, for this test"),
                    _ => {}
                }
                of.iter().map(|t| Ok(vec![anchor_of(Some(t))])).collect()
            }
        });
        let h = sink.handle();
        h.push(&cp_of(Some("acme"), 36));
        wait_until(|| reads.load(Ordering::SeqCst) == 1);
        for t in ["beta", "gamma", "delta"] {
            h.push(&cp_of(Some(t), 36));
        }
        wait_until(|| sink.lanes.reads.lock().waiting.len() == 3);
        go.send(()).unwrap();
        wait_until(|| {
            sink.retry_lanes(); // The one that read ended with the panic.
            ["acme", "beta", "gamma", "delta"]
                .iter()
                .all(|t| fake.of(t) == [1020, 36])
        });
        sink.shutdown(Duration::from_secs(1));
    }

    /// Nothing waits for a lane that waits to read again, here for an hour: a stop and the end
    /// of its tenant's service have it deliver what it holds and end, a stop at once ends it,
    /// and a new term reads at once.
    #[test]
    fn a_stop_a_retire_and_a_new_term_end_the_wait_for_a_read() {
        for how in ["stop", "stop now", "retire", "term"] {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
            rt.block_on(l.ensure_ready());
            let fake = Arc::new(Fake::default());
            let reads = Arc::new(AtomicUsize::new(0));
            let sink = sink_that_reads(&fake, Duration::from_secs(3600), {
                let reads = reads.clone();
                move |of| {
                    let first = reads.fetch_add(1, Ordering::SeqCst) == 0;
                    let one = |t: &String| match first {
                        true => Err("the database is away".into()),
                        false => Ok(vec![anchor_of(Some(t))]),
                    };
                    of.iter().map(one).collect()
                }
            });
            sink.gate(crate::cluster::Workers::of(&l));
            let h = sink.handle();
            h.push(&cp_of(Some("acme"), 36));
            wait_until(|| reads.load(Ordering::SeqCst) == 1);
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(fake.of("acme"), [0_u64; 0], "{how}: it did not wait");
            let begun = Instant::now();
            match how {
                "stop" => {
                    sink.shutdown(Duration::from_secs(30));
                    assert_eq!(fake.of("acme"), [36], "{how}");
                }
                "stop now" => {
                    sink.shutdown(Duration::ZERO);
                    wait_until(|| !lane_runs(&sink, "acme"));
                    assert_eq!(fake.of("acme"), [0_u64; 0], "{how}");
                }
                "retire" => {
                    sink.retire_lanes_except(|_| false);
                    wait_until(|| !lane_runs(&sink, "acme"));
                    assert_eq!(fake.of("acme"), [36], "{how}");
                }
                _ => {
                    l.set_serving(None);
                    l.set_serving(Some(2));
                    rt.block_on(l.ensure_ready());
                    h.push(&cp_of(Some("acme"), 37));
                    wait_until(|| fake.of("acme").len() == 2);
                    assert_eq!(fake.of("acme"), [1020, 37], "{how}");
                }
            }
            assert!(begun.elapsed() < Duration::from_secs(10), "{how}");
            sink.shutdown(Duration::from_secs(1));
        }
    }

    /// A lane that waits for another lane's read, which here does not end, ends that wait too
    /// when it is stopped, and leaves the line.
    #[test]
    fn a_stop_ends_the_wait_for_another_lanes_read() {
        let fake = Arc::new(Fake::default());
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (wait, reads) = (Mutex::new(wait), Arc::new(AtomicUsize::new(0)));
        let sink = sink_that_reads(&fake, Duration::from_millis(1), {
            let reads = reads.clone();
            move |of| {
                reads.fetch_add(1, Ordering::SeqCst);
                let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(20));
                of.iter().map(|_| Ok(Vec::new())).collect()
            }
        });
        let h = sink.handle();
        h.push(&cp_of(Some("acme"), 36));
        wait_until(|| reads.load(Ordering::SeqCst) == 1);
        h.push(&cp_of(Some("beta"), 36));
        wait_until(|| sink.lanes.reads.lock().waiting.len() == 1);
        sink.retire_lanes_except(|t| t != "beta");
        wait_until(|| !lane_runs(&sink, "beta"));
        assert_eq!(fake.of("beta"), [36]);
        assert!(sink.lanes.reads.lock().waiting.is_empty());
        assert_eq!(fake.of("acme"), [0_u64; 0], "the other lane still reads");
        go.send(()).unwrap();
        wait_until(|| fake.of("acme") == [36]);
        sink.shutdown(Duration::from_secs(1));
    }

    /// Reads that go on failing hold a queue back for a bounded time: it then delivers, and
    /// says so in one line at error level.
    #[test]
    fn a_read_that_goes_on_failing_does_not_hold_the_queue_for_good() {
        #[derive(Debug)]
        struct Away(AtomicUsize);
        impl Settle<Shipped> for Arc<Away> {
            fn settled(&self, _item: &Shipped, _how: Settled) {}
            fn first(
                &self,
                _term: Option<Term>,
                _over: &dyn Fn() -> bool,
            ) -> Result<Vec<Shipped>, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err("one row cannot be read".into())
            }
            fn first_within(&self) -> Duration {
                Duration::from_millis(300)
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || Lines(writer.clone()))
            .finish();
        let (fake, away) = (
            Arc::new(Fake::default()),
            Arc::new(Away(AtomicUsize::new(0))),
        );
        let begun = Instant::now();
        tracing::subscriber::with_default(subscriber, || {
            let q = Queue::start_with(
                Box::new(FakeRef(fake.clone())),
                limits(16, Duration::from_secs(60)),
                QueueRole::Checkpoints,
                Metrics::new(),
                Some(Box::new(away.clone())),
            )
            .unwrap();
            q.handle().push(owed(None, 36));
            wait_until(|| fake.of("") == [36]);
            assert!(begun.elapsed() >= Duration::from_millis(300));
            q.shutdown(Duration::from_secs(1));
        });
        assert!(away.0.load(Ordering::SeqCst) > 2);
        let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        let level = |l: &str| text.lines().filter(|t| t.contains(l)).count();
        assert_eq!((level("ERROR"), level(" WARN")), (1, 1), "{text}");
    }

    /// The file sink writes an anchor as one more line, which `parse_shipped` skips and
    /// `parse_shipped_anchors` reads; S3 names it apart from the checkpoints.
    #[test]
    fn an_anchor_is_one_more_file_line_and_its_own_s3_object() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ckpt.jsonl");
        let d = FileDeliver::new(path.clone()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let a = Shipped::Anchor(ShippedAnchor::new(&anchor(20), None));
        for item in [
            Shipped::Checkpoint(ShippedCheckpoint::new(&cp(30), None)),
            a.clone(),
            Shipped::Checkpoint(ShippedCheckpoint::new(&cp(36), None)),
        ] {
            rt.block_on(d.deliver(&item)).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let cps = attenuo_audit::parse_shipped(&text).unwrap();
        assert_eq!(
            cps.iter().map(|c| c.checkpoint.seq).collect::<Vec<_>>(),
            [30, 36]
        );
        let anchors = attenuo_audit::parse_shipped_anchors(&text).unwrap();
        assert_eq!(anchors.len(), 1);
        assert_eq!((anchors[0].0, &anchors[0].1.anchor), (2, &anchor(20)));
        let s3 = S3Deliver::new(
            "http://127.0.0.1:9000".into(),
            "b".into(),
            "us-east-1".into(),
            "p/".into(),
            example_creds(),
            Duration::from_secs(1),
            &[],
        )
        .unwrap();
        let Shipped::Anchor(shipped) = &a else {
            unreachable!()
        };
        assert_eq!(
            s3.key(&a),
            format!("p/anchor-{:020}-{}.json", 20, &shipped.anchor_sha256[..16])
        );
        assert!(s3
            .key(&Shipped::Checkpoint(ShippedCheckpoint::new(&cp(30), None)))
            .starts_with("p/00000000000000000030-"));
    }

    #[test]
    fn a_full_queue_drops_the_oldest_counts_it_and_degrades() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let metrics = Metrics::new();
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(2, Duration::from_secs(3600)),
            None,
            metrics.clone(),
        )
        .unwrap();
        let h = sink.handle();
        h.push(&cp(1));
        // Seq 1 is in flight (failing); 2 and 3 fill the queue; 4 and 5 push out 2 and 3.
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        for s in 2..=5 {
            h.push(&cp(s));
        }
        let st = h.status();
        assert_eq!((st.queued, st.capacity), (2, 2));
        assert!(st.degraded, "a full queue is degraded");
        assert!(metrics
            .render()
            .contains("attenuo_audit_sink_dropped_total 2\n"));
        assert!(metrics
            .render()
            .contains("attenuo_audit_sink_queue_depth 2\n"));
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 3);
        assert_eq!(*fake.got.lock().unwrap(), vec![1, 4, 5]);
        assert!(!h.status().degraded);
        sink.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn degraded_once_failing_or_lagging_longer_than_max_lag() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            limits(100, Duration::from_millis(50)),
            None,
            Metrics::new(),
        )
        .unwrap();
        let h = sink.handle();
        assert!(!h.status().degraded, "idle is healthy");
        // The item's queue time and the first failure both fall between `before` and `after`,
        // so the status is checked at instants derived from those bounds, not at "now": how
        // long the threads took to get here (a loaded machine) does not change the outcome.
        let before = Instant::now();
        h.push(&cp(1));
        // `attempts` counts up inside `deliver`, before the delivery thread records the
        // failure under the lock, so wait for the recorded failure itself.
        wait_until(|| h.status().failing_for.is_some());
        let after = Instant::now();
        assert!(
            !h.status_at(before + Duration::from_millis(50)).degraded,
            "a failure no older than max_lag is not yet degraded"
        );
        let later = h.status_at(after + Duration::from_millis(200));
        assert!(later.degraded);
        assert!(later.lag >= Duration::from_millis(200));
        assert!(later.failing_for.unwrap() > Duration::from_millis(50));
        fake.fail.store(false, Ordering::SeqCst);
        wait_until(|| h.delivered() == 1);
        assert!(
            !h.status_at(Instant::now() + Duration::from_secs(10))
                .degraded
        );
        drop(sink);
    }

    #[test]
    fn shutdown_gives_up_after_the_grace_period() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let sink = CheckpointSink::with_deliver(
            Box::new(FakeRef(fake.clone())),
            SinkLimits {
                capacity: 4,
                max_lag: Duration::from_secs(1),
                backoff: Backoff {
                    initial: Duration::from_secs(30),
                    max: Duration::from_secs(30),
                },
            },
            None,
            Metrics::new(),
        )
        .unwrap();
        sink.handle().push(&cp(1));
        wait_until(|| fake.attempts.load(Ordering::SeqCst) >= 1);
        let started = Instant::now();
        sink.shutdown(Duration::from_millis(50));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a 30 s backoff does not hold up shutdown"
        );
    }

    #[derive(Debug)]
    struct Item(u64);

    impl QueueItem for Item {
        fn log_id(&self) -> String {
            format!("item {}", self.0)
        }
    }

    #[async_trait]
    impl Deliver<Item> for FakeRef {
        async fn deliver(&self, i: &Item) -> Result<(), String> {
            self.0.attempts.fetch_add(1, Ordering::SeqCst);
            if self.0.fail.load(Ordering::SeqCst) {
                return Err("down".into());
            }
            self.0.got.lock().unwrap().push(i.0);
            Ok(())
        }
    }

    /// The approval notifier's role: an item is dropped after `max_attempts`, counted under
    /// its own metrics, and the next one is delivered; the checkpoint series stay at zero.
    #[test]
    fn a_notice_queue_gives_up_after_max_attempts_and_moves_on() {
        let fake = Arc::new(Fake::default());
        fake.fail.store(true, Ordering::SeqCst);
        let metrics = Metrics::new();
        let q = Queue::start(
            Box::new(FakeRef(fake.clone())) as Box<dyn Deliver<Item>>,
            limits(16, Duration::from_secs(3600)),
            QueueRole::ApprovalNotices { max_attempts: 3 },
            metrics.clone(),
        )
        .unwrap();
        let h = q.handle();
        h.push(Item(1));
        h.push(Item(2));
        wait_until(|| {
            metrics
                .render()
                .contains("attenuo_approval_notify_dropped_total 2\n")
        });
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 6);
        let st = h.status();
        assert_eq!(st.queued, 0);
        assert!(
            st.failing_for.is_some(),
            "still failing until a delivery succeeds"
        );
        fake.fail.store(false, Ordering::SeqCst);
        h.push(Item(3));
        wait_until(|| h.delivered() == 1);
        assert_eq!(*fake.got.lock().unwrap(), vec![3]);
        assert_eq!(h.status().failing_for, None);
        let text = metrics.render();
        assert!(text.contains("attenuo_approval_notify_failures_total 6\n"));
        assert!(text.contains("attenuo_approval_notify_delivered_total 1\n"));
        assert!(text.contains("attenuo_audit_sink_failures_total 0\n"));
        assert!(text.contains("attenuo_audit_sink_dropped_total 0\n"));
        q.shutdown(Duration::from_secs(1));
    }

    /// SR-94: a failed delivery's error, which `/readyz` and the retry log line print, names
    /// neither the sink URL's query (it may carry a credential) nor its path.
    #[test]
    fn a_failed_webhook_delivery_does_not_log_the_url_sr94() {
        let d = WebhookDeliver::new(
            "http://127.0.0.1:1/ingest/path-marker?token=secret-marker".into(),
            None,
            Duration::from_secs(2),
            &[],
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(d.deliver(&Shipped::Checkpoint(ShippedCheckpoint::new(&cp(1), None))))
            .unwrap_err();
        assert!(err.starts_with("request failed"), "{err}");
        assert!(
            !err.contains("secret-marker") && !err.contains("path-marker"),
            "{err}"
        );
    }

    #[test]
    fn file_sink_appends_canonical_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ckpt.jsonl");
        let d = FileDeliver::new(path.clone()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for s in [1, 2] {
            rt.block_on(d.deliver(&Shipped::Checkpoint(ShippedCheckpoint::new(&cp(s), None))))
                .unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = attenuo_audit::parse_shipped(&text).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].checkpoint, cp(2));
        assert!(FileDeliver::new(dir.path().join("no/such/dir/x.jsonl")).is_err());
    }

    fn example_creds() -> S3Credentials {
        S3Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    /// The sink's PutObject carries the checksum headers an Object Lock bucket asks for
    /// (`x-amz-sdk-checksum-algorithm` with `x-amz-checksum-sha256`), and both are signed, in
    /// the canonical (sorted) order.
    #[test]
    fn the_put_object_canonical_request_signs_the_checksum_headers() {
        let body = b"Welcome to Amazon S3.";
        let digest = Sha256::digest(body);
        let headers = s3_put_headers(
            "127.0.0.1:9000".into(),
            &digest,
            "20130524T000000Z",
            Some("session-token"),
        );
        let payload_sha256 = hex::encode(digest);
        let r = SigV4Request {
            method: "PUT",
            canonical_uri: "/bucket/checkpoints/key.json",
            canonical_query: "",
            headers: &headers,
            payload_sha256: &payload_sha256,
            region: "us-east-1",
            service: "s3",
            amz_date: "20130524T000000Z",
            creds: &example_creds(),
        };
        let (canonical, signed) = sigv4_canonical_request(&r);
        let hex_hash = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
        assert_eq!(hex::encode(digest), hex_hash);
        let b64 = "RM591nyVng01JP+sF3Hfu6h9K2tLTpnkIDSouAP4sHI=";
        assert_eq!(
            canonical,
            format!(
                "PUT\n/bucket/checkpoints/key.json\n\n\
                 content-type:application/json\n\
                 host:127.0.0.1:9000\n\
                 x-amz-checksum-sha256:{b64}\n\
                 x-amz-content-sha256:{hex_hash}\n\
                 x-amz-date:20130524T000000Z\n\
                 x-amz-sdk-checksum-algorithm:SHA256\n\
                 x-amz-security-token:session-token\n\n\
                 content-type;host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;\
                 x-amz-sdk-checksum-algorithm;x-amz-security-token\n\
                 {hex_hash}"
            )
        );
        assert_eq!(
            signed,
            "content-type;host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;\
             x-amz-sdk-checksum-algorithm;x-amz-security-token"
        );
        // The checksum is the standard (padded) base64 of the same SHA-256 as the hex.
        use base64::Engine as _;
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
            digest.to_vec()
        );
        // Without STS credentials there is no token header, and the rest is unchanged.
        let plain = s3_put_headers("h".into(), &digest, "20130524T000000Z", None);
        assert_eq!(plain.len(), headers.len() - 1);
        assert!(plain.iter().all(|(k, _)| k != "x-amz-security-token"));
    }

    #[test]
    fn config_validation_names_missing_and_foreign_fields() {
        let mut c = SinkSection::new(SinkKind::Webhook);
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("needs `url`"));
        c.url = Some("ftp://x".into());
        assert!(c.validate().is_err());
        c.url = Some("https://hooks.example/ckpt".into());
        c.validate().unwrap();
        c.path = Some("/x".into());
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("does not use path"));
        let mut s3 = SinkSection::new(SinkKind::S3);
        s3.endpoint = Some("https://s3.example/extra".into());
        s3.bucket = Some("b".into());
        assert!(s3
            .validate()
            .unwrap_err()
            .to_string()
            .contains("without a path"));
        s3.endpoint = Some("http://127.0.0.1:9000".into());
        s3.validate().unwrap();
        for ok in [
            "http://127.0.0.1:9000/",
            "https://s3.eu-west-1.amazonaws.com",
            "http://[::1]:9000",
            "https://S3.Example.com:443",
        ] {
            s3.endpoint = Some(ok.into());
            s3.validate().unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        let mut f = SinkSection::new(SinkKind::File);
        f.path = Some("/x".into());
        f.queue_capacity = 0;
        assert!(f.validate().is_err());
    }

    /// SR-119: an endpoint the URL parser reads with no host (`http://`), or with a path the
    /// string check missed (a backslash, which WHATWG reads as `/`), is refused at start. With
    /// `http://` the request URL `http:///<bucket>/<key>` parses with the bucket as its host,
    /// so the PUT, its signature and any session token went to whatever the bucket names, and
    /// the signed host (`""`) was not the one sent.
    #[test]
    fn an_s3_endpoint_the_url_parser_reads_differently_is_refused_sr119() {
        // What the parser does with the request URL such an endpoint makes.
        let u = reqwest::Url::parse("http:///evil.example/attenuo/checkpoints/k.json").unwrap();
        assert_eq!(u.host_str(), Some("evil.example"));
        let mut s3 = SinkSection::new(SinkKind::S3);
        s3.bucket = Some("evil.example".into());
        for bad in [
            "http://",
            "https://",
            "http:///",
            "http://minio:9000\\evil",
            "https://s3.example\\",
            "http://minio:9000\t",
        ] {
            s3.endpoint = Some(bad.into());
            let e = s3.validate().unwrap_err().to_string();
            assert!(e.contains("[audit.sink] endpoint"), "{bad}: {e}");
        }
        for bad in ["http://", "https://minio:9000\\evil"] {
            let e = S3Deliver::new(
                bad.into(),
                "evil.example".into(),
                "us-east-1".into(),
                "p/".into(),
                example_creds(),
                Duration::from_secs(1),
                &[],
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("endpoint"), "{bad}: {e}");
        }
        S3Deliver::new(
            "http://127.0.0.1:9000/".into(),
            "b".into(),
            "us-east-1".into(),
            "p/".into(),
            example_creds(),
            Duration::from_secs(1),
            &[],
        )
        .unwrap();
    }

    /// The `<Code>` of an S3 error answer is reported; anything that is not a short ASCII
    /// word is not, so a store cannot put its own text in the log.
    #[test]
    fn the_s3_error_code_is_read_from_the_answer() {
        let xml = |code: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code>\
                 <Message>m</Message></Error>"
            )
        };
        for code in ["ExpiredToken", "InvalidTokenId", "SignatureDoesNotMatch"] {
            assert_eq!(
                s3_error_code_of(xml(code).as_bytes()).as_deref(),
                Some(code)
            );
        }
        for bad in ["", "two words", "x\nforged log line", &"A".repeat(65)] {
            assert_eq!(s3_error_code_of(xml(bad).as_bytes()), None, "{bad:?}");
        }
        assert_eq!(s3_error_code_of(b"<html>Forbidden</html>"), None);
        assert_eq!(s3_error_code_of(&[0xff, 0xfe]), None);
    }
}
