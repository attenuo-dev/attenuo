//! The two notifiers: the approval notifier (`[approvals.notify]`) tells a webhook the
//! deployment owns that an approval is waiting, and again when it was decided or expired, so an
//! operator does not have to watch the console; the revocation notifier (`[leases.notify]`)
//! tells a webhook that leases were revoked, so an enforcement point outside the server learns
//! of it without asking. Both run on the same code ([`NoticeStream`] says which one a notice
//! belongs to) and differ only in what they send and when.
//!
//! Where: [`NotifierHandle::pending`] is called by the pipeline after a new pending approval
//! and its `approval_request` record were written, and [`NotifierHandle::decided`] by the
//! approval routes after the decision and its `approval_grant` record were.
//! [`LeaseNotifier::revoked`] is called by the two revocation routes after the revocation and
//! its `lease_revoke` record were written, once per request that revoked at least one lease.
//! Each builds a small JSON document, stores it as one row of the lease store's
//! `notice_outbox` table (one local insert, never the network) and queues it. Delivery runs
//! on the `[audit.sink]` queue ([`crate::sink::Queue`], role [`QueueRole::ApprovalNotices`]
//! or [`QueueRole::LeaseNotices`]): bounded, oldest dropped when full, one background thread
//! per notifier, jittered exponential backoff, and given up after `max_attempts`. The queue's
//! [`Settle`] hook ([`OutboxSettle`]) marks each row delivered or given up, and records the
//! attempts and the next try of a failed one. Approval expiry has no request to hang on, so a
//! watcher thread keeps the pending approvals by expiry time and, once one is due, reads it
//! from the lease store and queues `approval.expired` if it is still pending. A lease that
//! expires sends nothing: the enforcement point already knows its `exp`.
//!
//! The two notifiers share the outbox table and keep apart by the namespace of the row's type
//! (`approval.` or `lease.`, [`NoticeStream::kind_prefix`]): each reads, counts and prunes only
//! its own rows, so each has its own backlog, gauge and retention.
//!
//! Restarts: on start the rows still open (queued, or in flight, when the last process
//! stopped) are delivered again, oldest first, with their attempts so far. The delivery thread
//! reads them from the outbox a batch of at most half of `queue_capacity` at a time, whenever
//! the queue runs empty (the other half is room, SR-98), so a backlog longer than the queue is
//! delivered whole instead of being dropped for lack of room (SR-93). Until it has caught up,
//! a notice stored meanwhile is not queued: it waits in the outbox and is read there behind
//! every row stored before it, so the notices of one approval go out in the order they were
//! stored (`approval.pending` before its `approval.expired` or `approval.decided`) across a
//! restart too. Once a read of the outbox finds nothing left, notices are queued as they are
//! stored again. And every approval still pending in the store is watched again,
//! so one that expired while the server was down gets its `approval.expired` at once, behind
//! its `approval.pending` if that was still in the outbox. The notice id (`event_id`) is derived from the
//! approval id and the type ([`event_id_for`]) and is unique in the table, so finding such an
//! expiry a second time queues nothing. Rows delivered or given up are deleted
//! `outbox_retention_seconds` later by the watcher; an approval that expired longer ago than
//! that is not looked at on start, since its notice may already be gone from the table.
//!
//! Best effort: a notification can be late, dropped (counted in
//! `attenuo_approval_notify_dropped_total` or `attenuo_lease_notify_dropped_total`) or
//! delivered twice: after a retry whose answer was lost, or when the process stopped between a
//! delivery and the write marking it delivered. The receiver deduplicates by `event_id`.
//! Nothing here can change a decision or a revocation, and a receiver that is down or slow
//! never holds up a request. A `lease.revoked` notice is a hint: the revocation is in force
//! in the server whether or not it arrives, and an enforcement point that must be sure still
//! asks.
//!
//! The documents carry no token and no arguments: an approval notice has only the call hash
//! (`ToolCall::call_hash`, SHA-256 over server, tool and arguments) to stand for the call, a
//! revocation notice only lease ids, names and times. Each request is signed:
//! `X-Attenuo-Signature: t=<unix seconds>,v1=<hex HMAC-SHA-256 of "<t>.<body>">` under the
//! secret in the environment variable `secret_env` ([`signature`]).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use attenuo_audit::{
    Approval, ApprovalState, ApprovalStore, AuditError, NewNotice, NoticeOutbox, OutboxNotice,
    SealingFault, TenantServerStore,
};
use attenuo_core::{Clock, LeaseId, TenantId, UntrustedKind};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::{
    ForApprovals, LeaseNotifySection, NotifySection, NotifyTarget, NOTIFY_SECRET_MIN_LEN,
};
use crate::metrics::{Metrics, NotifyCounters};
use crate::sink::{
    Backoff, Deliver, Queue, QueueHandle, QueueItem, QueueOwner, QueueRole, Settle, Settled,
    SinkLimits, SinkStatus,
};
use crate::tenancy::egress::{ClientEgress, Egress};

/// The signature header: `t=<unix seconds>,v1=<hex HMAC-SHA-256 of "<t>.<body>">`.
pub const SIGNATURE_HEADER: &str = "x-attenuo-signature";
/// The event type (`approval.pending`, `approval.decided`, `approval.expired`,
/// `lease.revoked`).
pub const EVENT_HEADER: &str = "x-attenuo-event";
/// The event id, the same on every retry of one notification.
pub const EVENT_ID_HEADER: &str = "x-attenuo-event-id";

/// Most pending approvals the expiry watcher keeps. Beyond this an approval gets no
/// `approval.expired` notice, and the miss is counted as a drop.
pub const MAX_WATCHED: usize = 10_000;

/// Most lease ids a `lease.revoked` notice lists in `lease_ids`, and so in `chain_ids`. A
/// selector revocation that matched more top leases than this sets `truncated`; a receiver
/// that needs every lease reads the tree from the admin API.
///
/// With [`MAX_NOTICE_TEXT_BYTES`] this bounds the body: at most 200 ids of 36 bytes (about
/// 8 KB with quotes and commas), plus `reason` and one selector string of at most 1024 bytes
/// each before JSON escaping (at most 6 KB each after it, if every byte were a control
/// character), plus the fixed fields, a session's chains (one per upstream it was opened
/// with) and the operator's configured name. So under 21 KB, and about 10 KB for text
/// without control characters.
pub const MAX_LEASE_NOTICE_IDS: usize = 100;

/// Most bytes of operator-typed text (`reason`, and the `user` or `chain_id` of `selector`)
/// a `lease.revoked` notice carries. Longer text is cut at a character boundary and ends in
/// [`CUT_MARKER`], within this many bytes. Only the notice is cut: the audit record and the
/// HTTP response keep the full text.
pub const MAX_NOTICE_TEXT_BYTES: usize = 1024;

/// What ends text [`MAX_NOTICE_TEXT_BYTES`] cut.
pub const CUT_MARKER: &str = "\u{2026}";

/// `text` cut to at most [`MAX_NOTICE_TEXT_BYTES`] bytes at a character boundary, ending in
/// [`CUT_MARKER`] when cut. Text that fits is returned as it is.
pub fn cap_notice_text(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= MAX_NOTICE_TEXT_BYTES {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut end = MAX_NOTICE_TEXT_BYTES - CUT_MARKER.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    std::borrow::Cow::Owned(format!("{}{CUT_MARKER}", &text[..end]))
}

/// `selector` with its `user` and `chain_id` strings cut by [`cap_notice_text`]. Other members
/// (a session's tag and chains) are the server's own and are kept.
fn cap_selector(selector: &Option<Value>) -> Option<Value> {
    let mut out = selector.clone()?;
    if let Some(obj) = out.as_object_mut() {
        for key in ["user", "chain_id"] {
            if let Some(Value::String(v)) = obj.get_mut(key) {
                if let std::borrow::Cow::Owned(cut) = cap_notice_text(v) {
                    *v = cut;
                }
            }
        }
    }
    Some(out)
}

/// How long after `expires_at` the watcher looks, so the store agrees it has expired.
const EXPIRY_GRACE: Duration = Duration::from_millis(250);

/// How often the watcher deletes outbox rows settled more than `outbox_retention_seconds` ago.
/// It also does so once at start.
pub const OUTBOX_PRUNE_PERIOD: Duration = Duration::from_secs(3600);

/// Which notifier a notice belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeStream {
    /// `[approvals.notify]`: `approval.*` notices.
    Approvals,
    /// `[leases.notify]`: `lease.*` notices.
    Leases,
}

impl NoticeStream {
    /// The config section, as log lines name it.
    pub fn section(self) -> &'static str {
        match self {
            Self::Approvals => "[approvals.notify]",
            Self::Leases => "[leases.notify]",
        }
    }

    /// The start of the type of every notice of this notifier, which is how its rows of the
    /// shared outbox table are told apart from the other's.
    pub fn kind_prefix(self) -> &'static str {
        match self {
            Self::Approvals => "approval.",
            Self::Leases => "lease.",
        }
    }

    fn role(self, max_attempts: u32) -> QueueRole {
        match self {
            Self::Approvals => QueueRole::ApprovalNotices { max_attempts },
            Self::Leases => QueueRole::LeaseNotices { max_attempts },
        }
    }

    fn counters(self, m: &Metrics) -> &NotifyCounters {
        match self {
            Self::Approvals => m.approval_notify(),
            Self::Leases => m.lease_notify(),
        }
    }
}

/// What a notice tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// The call was gated and its approval is waiting (`approval.pending`).
    Pending,
    /// The approval was granted or declined (`approval.decided`).
    Decided,
    /// The approval expired undecided (`approval.expired`).
    Expired,
    /// A revocation request revoked at least one lease (`lease.revoked`).
    LeaseRevoked,
}

impl NoticeKind {
    /// The event type, as sent in [`EVENT_HEADER`] and the body's `type`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "approval.pending",
            Self::Decided => "approval.decided",
            Self::Expired => "approval.expired",
            Self::LeaseRevoked => "lease.revoked",
        }
    }

    /// The kind [`as_str`](Self::as_str) names.
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Decided,
            Self::Expired,
            Self::LeaseRevoked,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }

    /// The notifier that sends this kind.
    pub fn stream(self) -> NoticeStream {
        match self {
            Self::Pending | Self::Decided | Self::Expired => NoticeStream::Approvals,
            Self::LeaseRevoked => NoticeStream::Leases,
        }
    }
}

/// The `event_id` of the `kind` notice about `id`: a UUID (version 8, RFC 9562) made of the
/// first 16 bytes of SHA-256 over a label, the type and the id. For an approval notice `id` is
/// the approval id: an approval gets at most one notice of each type. For `lease.revoked` it
/// is [`LeaseRevocation::event_key`], the id of the revocation's `lease_revoke` audit record:
/// one notice per revocation request. Either way this names the notice, and it is the same on
/// every attempt and after a restart.
pub fn event_id_for(kind: NoticeKind, id: &str) -> String {
    event_id_in(None, kind, id)
}

/// [`event_id_for`] of a notice of the tenant `tenant`: for a tenant other than the default,
/// its name is hashed in too, so two tenants' notices never share an `event_id` (which is
/// unique in the whole outbox table) whatever their ids; for the default tenant (`None` or
/// the default) it is [`event_id_for`], as before tenants.
pub fn event_id_in(tenant: Option<&TenantId>, kind: NoticeKind, id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(match kind.stream() {
        NoticeStream::Approvals => b"attenuo approval notice\0".as_slice(),
        NoticeStream::Leases => b"attenuo lease notice\0".as_slice(),
    });
    if let Some(t) = tenant.filter(|t| !t.is_default()) {
        h.update(b"tenant\0");
        h.update(t.as_str().as_bytes());
        h.update(b"\0");
    }
    h.update(kind.as_str().as_bytes());
    h.update(b"\0");
    h.update(id.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize()[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).to_string()
}

/// One notification, its body fixed when it was first queued.
#[derive(Debug, Clone)]
pub struct Notice {
    /// What the notice tells.
    pub kind: NoticeKind,
    /// What it is about: the approval's id, or for `lease.revoked` the first lease the
    /// revocation named. Kept in the outbox row and named in log lines.
    pub about: String,
    /// The same on every attempt and after a restart ([`event_id_for`]).
    pub event_id: String,
    /// The JSON document, exactly as sent and signed.
    pub body: Vec<u8>,
    /// Its `notice_outbox` row; `None` when storing it failed (then it lives in memory only).
    pub row: Option<i64>,
    /// Failed attempts before it was queued (a row reloaded after a restart).
    pub attempts: u32,
}

impl Notice {
    /// The notice of `kind` for approval `a`, its body built and fixed now; not yet stored.
    pub fn new(kind: NoticeKind, a: &Approval) -> Self {
        Self::new_in(None, kind, a)
    }

    /// [`new`](Self::new) for a notice of the tenant `tenant` ([`event_id_in`]).
    pub fn new_in(tenant: Option<&TenantId>, kind: NoticeKind, a: &Approval) -> Self {
        let event_id = event_id_in(tenant, kind, &a.id);
        let body = serde_json::to_vec(&notice_json(kind, &event_id, a)).unwrap_or_default();
        Self {
            kind,
            about: a.id.clone(),
            event_id,
            body,
            row: None,
            attempts: 0,
        }
    }

    /// The `lease.revoked` notice of revocation `r`, its body built and fixed now; not yet
    /// stored.
    pub fn lease_revoked(r: &LeaseRevocation) -> Self {
        Self::lease_revoked_in(None, r)
    }

    /// [`lease_revoked`](Self::lease_revoked) for a notice of the tenant `tenant`
    /// ([`event_id_in`]).
    pub fn lease_revoked_in(tenant: Option<&TenantId>, r: &LeaseRevocation) -> Self {
        let kind = NoticeKind::LeaseRevoked;
        let event_id = event_id_in(tenant, kind, &r.event_key());
        let body = serde_json::to_vec(&lease_notice_json(&event_id, r)).unwrap_or_default();
        Self {
            kind,
            about: r.lease_ids.first().map(|l| l.0.clone()).unwrap_or_default(),
            event_id,
            body,
            row: None,
            attempts: 0,
        }
    }

    /// A row of the outbox, as stored. `None` for a type this version does not know.
    pub fn from_outbox(r: OutboxNotice) -> Option<Self> {
        Some(Self {
            kind: NoticeKind::parse(&r.kind)?,
            about: r.approval_id,
            event_id: r.event_id,
            body: r.body,
            row: Some(r.id),
            attempts: r.attempts,
        })
    }
}

impl QueueItem for Notice {
    fn log_id(&self) -> String {
        format!("{} {}", self.kind.as_str(), self.about)
    }

    fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// The queue's [`Settle`] hook: keeps each notice's outbox row in step with its delivery. A
/// write the store refuses for a passing reason (`transient`: a busy pool or connection, a
/// lost link) is tried again a few times (`SETTLE_WAITS`); one that still fails is logged
/// and leaves the row open, so it is delivered again by the next sweep or restart (the
/// receiver deduplicates by `event_id`).
///
/// It also hands the delivery thread the rows a restart left open, and those stored while it
/// works through them (`Backlog`), a batch at a time whenever the queue runs empty, so that
/// none is dropped for lack of room (SR-93) and they go out in the order they were stored.
/// It reads only the rows of its own notifier ([`NoticeStream::kind_prefix`]). When the
/// queue is idle it reads the outbox again now and then (a sweep, every `sweep_every` plus
/// up to as much again at random): a row stored where no running notifier queued it is
/// delivered within that time.
pub struct OutboxSettle {
    stream: NoticeStream,
    store: Arc<dyn NoticeOutbox>,
    metrics: Arc<Metrics>,
    /// A tenant's notifier's own counters ([`NotifierOwner`]); `None` for the platform's.
    own: Option<Arc<NotifyCounters>>,
    backlog: Arc<Backlog>,
    clock: Arc<dyn Clock>,
    /// The shortest time between two sweeps ([`OUTBOX_SWEEP_EVERY`]).
    sweep_every: Duration,
}

impl std::fmt::Debug for OutboxSettle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxSettle")
            .field("stream", &self.stream)
            .field("backlog", &self.backlog)
            .finish_non_exhaustive()
    }
}

/// The waits before each new try of a settle write the store refused for a passing reason:
/// three more tries, about a second in all, on the delivery thread.
const SETTLE_WAITS: [Duration; 3] = [
    Duration::from_millis(50),
    Duration::from_millis(200),
    Duration::from_millis(800),
];

/// The longest wait before the backlog is read again after a read the store refused for a
/// passing reason; the wait doubles from [`BACKLOG_RETRY_FIRST`] up to it.
const BACKLOG_RETRY_MAX: Duration = Duration::from_secs(5);
/// The first such wait.
const BACKLOG_RETRY_FIRST: Duration = Duration::from_millis(100);

/// Reads in a row refused for a passing reason after which the drain ends as for any other
/// failure (the rows left stay open for the next sweep): about ten minutes of tries.
const BACKLOG_RETRY_TRIES: u32 = 125;

/// The shortest time between two sweeps of an idle notifier's outbox ([`OutboxSettle`]); each
/// waits this plus up to as much again at random, so that tenants do not read at once.
pub(crate) const OUTBOX_SWEEP_EVERY: Duration = Duration::from_secs(30);

/// The open notices one tenant's notifier keeps in the outbox at most. Past it, the oldest
/// open notice is given up and counted as dropped; the request that made the new one is
/// never refused. A held notifier or a receiver down for long fills the outbox no further.
pub(crate) const TENANT_OUTBOX_OPEN_MAX: u64 = 10_000;

/// A store error that may pass if tried again soon: the pool, a job's connection or a share
/// was busy (`Overloaded`), the database could not be reached or answered with an error
/// (`Storage`, `Database`), or the tenant's keys cannot be had now (`Sealing`, `Unavailable`).
/// On Postgres the notifiers of every tenant share one connection per kind of work, so a busy
/// connection is an everyday event, not a fault.
fn transient(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Overloaded(_)
            | AuditError::Storage(_)
            | AuditError::Database(_)
            | AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            }
    )
}

/// The outbox rows not yet handed to the queue after a restart: the open ones with a row id
/// above `after`, the last row handed. While `draining`, [`Emitter::emit`] stores a new notice
/// without queuing it, so the delivery thread reads it from the outbox behind every row stored
/// before it; the first read that finds no row (or fails) clears `draining`, and from then on
/// notices are queued when stored, until the next sweep drains again from the first open row.
/// `draining` changes only with `after` locked, and `emit` decides with it locked too, so a
/// notice is either read from the outbox or queued, never both: the rows queued are kept in
/// `queued` until settled, and a read skips them. A read runs without the lock; a notice
/// stored and left to the drain meanwhile (`Cursor::stored`) makes the drain read again
/// before it ends, so none is left behind.
///
/// A notice stored during the drain gets a row id above `after`: SQLite gives a new row an id
/// above every id in the table, and the row `after` names is the last of the batch being
/// delivered, which stays open (so unpruned) until that batch is through; the next read
/// follows as soon as the queue runs empty. The other notifier's rows in the same table do
/// not change this: they only take ids in between, which this notifier's reads skip.
///
/// **Terms** (a gated notifier, ADR-0037 section 2; plan PR 7b-2b). The cursor also names the
/// term whose notices the queue holds. At each new term the delivery thread drops the notices
/// an earlier term queued, and reads every open row again from the start
/// ([`OutboxSettle::begin_term`]): rows another leader stored, or this node stored and did not
/// deliver before it lost the lead, are delivered by whichever node leads now. A notice is
/// queued only by a request of the term the queue holds; any other is left in the outbox,
/// where the drain of its term reads it. Both decide with the cursor locked.
#[derive(Debug, Default)]
struct Backlog {
    cursor: Mutex<Cursor>,
    draining: AtomicBool,
    /// Reads in a row the store refused for a passing reason ([`transient`]); the drain goes
    /// on, read again after a wait that grows with it ([`Settle::refill_again`]).
    failed_reads: AtomicU32,
    /// The rows queued in memory and not yet settled: a read of the outbox skips them. Taken
    /// after `cursor` when both are.
    queued: Mutex<HashSet<i64>>,
    /// When the next sweep is due; `None` until the first is set.
    sweep_at: Mutex<Option<Instant>>,
}

/// Where the backlog's reads are, and the term of the queue (`None` ungated, or before the
/// first term).
#[derive(Debug, Default)]
struct Cursor {
    after: i64,
    term: Option<(u64, u64)>,
    /// Notices stored and left to the drain so far: a read that finds nothing ends the drain
    /// only when none was stored since it began.
    stored: u64,
}

impl Backlog {
    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Cursor> {
        self.cursor.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn queued(&self) -> std::sync::MutexGuard<'_, HashSet<i64>> {
        self.queued.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sweep_at(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.sweep_at.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl OutboxSettle {
    fn counters(&self) -> &NotifyCounters {
        self.own
            .as_deref()
            .unwrap_or_else(|| self.stream.counters(&self.metrics))
    }

    /// The next open rows of the backlog, oldest first, at most `room`, less the rows queued
    /// now. A row of a type this version does not know is skipped. A read that finds nothing
    /// ends the backlog, unless a notice was left to it meanwhile. A read the store refuses
    /// for a passing reason ([`transient`]) does not: it returns nothing, and the queue asks
    /// again after a wait ([`Settle::refill_again`]), up to [`BACKLOG_RETRY_TRIES`] times in
    /// a row. Any other failure, or one more, ends it, logged, and the rows left stay open for
    /// the next sweep. The store is read without the cursor locked, so a request that stores
    /// a notice meanwhile never waits on it.
    fn next_backlog(&self, room: usize) -> Vec<Notice> {
        let section = self.stream.section();
        let prefix = self.stream.kind_prefix();
        loop {
            let (after, term, stored) = {
                let cursor = self.backlog.lock();
                if !self.backlog.is_draining() || room == 0 {
                    return Vec::new();
                }
                (cursor.after, cursor.term, cursor.stored)
            };
            let read = self
                .store
                .outbox_open_between_of(prefix, after, i64::MAX, room);
            let mut cursor = self.backlog.lock();
            if cursor.after != after || cursor.term != term || !self.backlog.is_draining() {
                // A new term or drain began meanwhile: read from where it is now.
                continue;
            }
            let rows = match read {
                Ok(rows) => {
                    self.backlog.failed_reads.store(0, Ordering::Release);
                    rows
                }
                Err(e)
                    if transient(&e)
                        && self.backlog.failed_reads.load(Ordering::Acquire)
                            < BACKLOG_RETRY_TRIES =>
                {
                    let n = self.backlog.failed_reads.fetch_add(1, Ordering::AcqRel) + 1;
                    tracing::warn!(error = %e, failed_reads = n, "{section} could not read the outbox for now: reading it again soon");
                    return Vec::new();
                }
                Err(e) => {
                    self.backlog.failed_reads.store(0, Ordering::Release);
                    tracing::error!(error = %e, "{section} could not read the outbox: the notices left in it are read again by the next sweep");
                    self.backlog.draining.store(false, Ordering::Release);
                    return Vec::new();
                }
            };
            let Some(last) = rows.last() else {
                if cursor.stored != stored {
                    // A notice was left to the drain while it read: read again.
                    continue;
                }
                self.backlog.draining.store(false, Ordering::Release);
                return Vec::new();
            };
            cursor.after = last.id;
            let mut queued = self.backlog.queued();
            let notices: Vec<Notice> = rows
                .into_iter()
                .filter(|row| queued.insert(row.id))
                .filter_map(|row| {
                    let n = Notice::from_outbox(row);
                    if n.is_none() {
                        // Kept in `queued`, so a sweep does not warn of it again.
                        tracing::warn!("{section} outbox row of an unknown type: skipped");
                    }
                    n
                })
                .collect();
            if !notices.is_empty() {
                return notices;
            }
        }
    }

    /// Whether a sweep is due now; when it is, the next is set. The first call only sets it.
    fn sweep_due(&self, now: Instant) -> bool {
        let mut at = self.backlog.sweep_at();
        match *at {
            Some(t) if now < t => false,
            Some(_) => {
                *at = Some(self.next_sweep(now));
                true
            }
            None => {
                *at = Some(self.next_sweep(now));
                false
            }
        }
    }

    /// When the sweep after one at `now` is due: `sweep_every` plus up to as much again.
    fn next_sweep(&self, now: Instant) -> Instant {
        let spread = self.sweep_every.mul_f64(crate::sink::Jitter::new().unit());
        crate::sink::instant_after(now, self.sweep_every.saturating_add(spread))
    }

    /// Start a sweep: drain again from the first open row (the rows queued now are skipped).
    fn begin_sweep(&self) {
        let mut cursor = self.backlog.lock();
        if !self.backlog.is_draining() {
            cursor.after = 0;
            self.backlog.draining.store(true, Ordering::Release);
        }
    }
}

/// The wait before the backlog is read again after `n` reads in a row the store refused for a
/// passing reason: doubling from [`BACKLOG_RETRY_FIRST`], at most [`BACKLOG_RETRY_MAX`].
fn backlog_retry_wait(n: u32) -> Duration {
    BACKLOG_RETRY_FIRST
        .saturating_mul(1u32 << n.saturating_sub(1).min(16))
        .min(BACKLOG_RETRY_MAX)
}

/// `now` plus `d`, or the latest time the clock holds when that is past it: never a panic.
fn utc_after(now: OffsetDateTime, d: Duration) -> OffsetDateTime {
    time::Duration::try_from(d)
        .ok()
        .and_then(|d| now.checked_add(d))
        .unwrap_or_else(|| time::PrimitiveDateTime::MAX.assume_offset(now.offset()))
}

/// `now` less `d`, or the earliest time the clock holds when that is before it: never a
/// panic (a retention that long keeps everything).
fn utc_before(now: OffsetDateTime, d: Duration) -> OffsetDateTime {
    time::Duration::try_from(d)
        .ok()
        .and_then(|d| now.checked_sub(d))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

impl Settle<Notice> for OutboxSettle {
    fn settled(&self, n: &Notice, how: Settled) {
        let Some(row) = n.row else {
            return;
        };
        let write = || {
            let now = self.clock.now_utc();
            match how {
                Settled::Delivered => self.store.outbox_delivered(row, now),
                Settled::GaveUp { attempts } => self.store.outbox_given_up(row, attempts, now),
                Settled::Dropped => self.store.outbox_given_up(row, n.attempts, now),
                Settled::Retry { attempts, wait } => self
                    .store
                    .outbox_retry(row, attempts, utc_after(now, wait))
                    .map(|()| false),
            }
        };
        let mut closed = write();
        // A drop is told on the thread that pushed (a request's): no waits there.
        let waits: &[Duration] = if how == Settled::Dropped {
            &[]
        } else {
            &SETTLE_WAITS
        };
        for wait in waits {
            match &closed {
                Err(e) if transient(e) => {
                    std::thread::sleep(*wait);
                    closed = write();
                }
                _ => break,
            }
        }
        match closed {
            Ok(true) => self.counters().outbox_closed(),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                notice = %n.log_id(),
                error = %e,
                "{} could not update the outbox row: it may be delivered again by the next sweep",
                self.stream.section()
            ),
        }
        // Out of the queue (written first, so a read that still finds the row open finds it
        // queued): a later sweep may read it again only if the write failed.
        if !matches!(how, Settled::Retry { .. }) {
            self.backlog.queued().remove(&row);
        }
    }

    fn refill(&self, room: usize) -> Vec<Notice> {
        if !self.backlog.is_draining() {
            if !self.sweep_due(Instant::now()) {
                return Vec::new();
            }
            self.begin_sweep();
            let found = self.next_backlog(room);
            if !found.is_empty() {
                tracing::info!(
                    notices = found.len(),
                    "{} found notices open in the outbox and not queued: delivering them",
                    self.stream.section()
                );
            }
            return found;
        }
        self.next_backlog(room)
    }

    fn refill_again(&self) -> Option<Duration> {
        let n = self.backlog.failed_reads.load(Ordering::Acquire);
        if self.backlog.is_draining() {
            return (n > 0).then(|| backlog_retry_wait(n));
        }
        // Idle: ask again when the next sweep is due.
        let now = Instant::now();
        let mut at = self.backlog.sweep_at();
        let t = *at.get_or_insert_with(|| self.next_sweep(now));
        Some(t.saturating_duration_since(now))
    }

    /// A new term: drop what an earlier term queued, and read every open row again, oldest
    /// first, with new notices waiting behind them (`Backlog`).
    fn begin_term(&self, term: (u64, u64), clear: &dyn Fn()) -> Vec<Notice> {
        let mut cursor = self.backlog.lock();
        clear();
        cursor.term = Some(term);
        cursor.after = 0;
        self.backlog.draining.store(true, Ordering::Release);
        // A new drain: its count of refused reads starts again, and nothing of an earlier
        // term stays queued.
        self.backlog.failed_reads.store(0, Ordering::Release);
        self.backlog.queued().clear();
        drop(cursor);
        let section = self.stream.section();
        match self.store.outbox_open_count_of(self.stream.kind_prefix()) {
            Ok(n) => {
                self.counters().outbox_rows(n);
                if n > 0 {
                    tracing::info!(
                        notices = n,
                        term = term.0,
                        epoch = term.1,
                        "{section} this node leads a new term: delivering the notices still open"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "{section} could not count the outbox"),
        }
        Vec::new()
    }
}

/// Stores a notice in the outbox, then queues it (or, while a restart's backlog drains, leaves
/// it to be read from the outbox in its turn, [`Backlog`]). Shared by the handle and the
/// watcher.
#[derive(Debug, Clone)]
struct Emitter {
    stream: NoticeStream,
    queue: QueueHandle<Notice>,
    store: Arc<dyn TenantServerStore>,
    metrics: Arc<Metrics>,
    clock: Arc<dyn Clock>,
    backlog: Arc<Backlog>,
    /// Delivered per term ([`Backlog`], "Terms").
    gated: bool,
    /// Whose notifier it is ([`NotifierOwner`]).
    owner: NotifierOwner,
}

impl Emitter {
    fn emit(&self, mut n: Notice) {
        // Gated, a notice belongs to the term of the request that made it.
        let term = if self.gated {
            crate::cluster::admitted_term()
        } else {
            None
        };
        // Stored first, without the cursor locked: the delivery thread never waits on it.
        if !self.store(&mut n) {
            return;
        }
        let mut cursor = self.backlog.lock();
        // Decided with the cursor locked: a drain may have begun or ended meanwhile, and a
        // new term may have begun.
        let queue_now =
            !self.backlog.is_draining() && cursor.term == term && (!self.gated || term.is_some());
        if let Some(row) = n.row {
            if queue_now {
                if !self.backlog.queued().insert(row) {
                    // A drain read it already: queued once.
                    return;
                }
                self.queue.push_in(n, term);
            } else {
                // Stored: the drain reads it behind the rows before it (or the next term's).
                cursor.stored = cursor.stored.wrapping_add(1);
                if self.gated && term.is_none() {
                    tracing::warn!(
                        notice = %n.log_id(),
                        "{} a notice made outside a request's term waits in the outbox for the \
                         next term",
                        self.stream.section()
                    );
                }
            }
            return;
        }
        // Not stored, so no drain can read it.
        if self.gated && !(term.is_some() && cursor.term == term) {
            // Of no term this queue holds: a node that does not lead it keeps nothing.
            self.counters().dropped();
            tracing::warn!(
                notice = %n.log_id(),
                "{} a notice that could not be stored is not of the term this node \
                 delivers: dropped",
                self.stream.section()
            );
            return;
        }
        // Queued now, in memory only.
        self.queue.push_in(n, term);
    }

    /// Store `n` in the outbox and set its row. `false` when it was stored before (an expiry
    /// found again after a restart: queued then, or done), so there is nothing to queue.
    fn store(&self, n: &mut Notice) -> bool {
        let new = NewNotice {
            event_id: &n.event_id,
            kind: n.kind.as_str(),
            approval_id: &n.about,
            body: &n.body,
        };
        match self.store.outbox_insert(new, self.clock.now_utc()) {
            Ok(Some(row)) => {
                n.row = Some(row);
                self.counters().outbox_opened();
                if self.owner.tenant.is_some() && self.counters().outbox_rows_now() > open_max() {
                    self.trim_outbox();
                }
            }
            // Stored before (an expiry found again after a restart): queued then, or done.
            Ok(None) => return false,
            Err(e) => tracing::warn!(
                notice = %n.log_id(),
                error = %e,
                "{} could not store the notice in the outbox: queued in memory only, so a \
                 restart before it is delivered loses it",
                self.stream.section()
            ),
        }
        true
    }

    /// Past [`TENANT_OUTBOX_OPEN_MAX`] open notices: give up the oldest until it holds no
    /// more, each counted as dropped. The gauge says when to look; the table says how many.
    /// A failure is logged and changes nothing: the request goes on.
    fn trim_outbox(&self) {
        let section = self.stream.section();
        let prefix = self.stream.kind_prefix();
        let max = open_max();
        let open = match self.store.outbox_open_count_of(prefix) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, "{section} could not count the outbox");
                return;
            }
        };
        self.counters().outbox_rows(open);
        let over = usize::try_from(open.saturating_sub(max)).unwrap_or(usize::MAX);
        if over == 0 {
            return;
        }
        let oldest = match self.store.outbox_open_between_of(prefix, 0, i64::MAX, over) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "{section} could not read the outbox to give up its oldest notices");
                return;
            }
        };
        let now = self.clock.now_utc();
        let mut given_up = 0u64;
        for row in oldest {
            match self.store.outbox_given_up(row.id, row.attempts, now) {
                Ok(true) => {
                    given_up += 1;
                    self.counters().outbox_closed();
                    self.counters().dropped();
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "{section} could not give up an outbox notice");
                    break;
                }
            }
        }
        if given_up > 0 {
            tracing::warn!(
                given_up,
                max,
                "{section} the outbox holds the most open notices it may: the oldest are \
                 given up and not delivered"
            );
        }
    }

    fn counters(&self) -> &NotifyCounters {
        self.owner
            .counters
            .as_deref()
            .unwrap_or_else(|| self.stream.counters(&self.metrics))
    }

    /// The notice of `kind` for `a`, with the `event_id` of this notifier's tenant.
    fn notice(&self, kind: NoticeKind, a: &Approval) -> Notice {
        Notice::new_in(self.owner.tenant.as_ref(), kind, a)
    }

    /// Run `f` as this notifier's background work: a tenant's as
    /// [`attenuo_audit::BackgroundJob::Notify`], so its store calls take that kind's
    /// connection and never a place of the tenant's requests; the platform's as it is.
    fn as_job<R>(&self, f: impl FnOnce() -> R) -> R {
        // A tenant's: every line logged meanwhile names the tenant.
        let _span =
            crate::sink::tenant_span(self.owner.tenant.as_ref().map(TenantId::as_str)).entered();
        match self.owner.job() {
            Some(job) => job.run(f),
            None => f(),
        }
    }
}

/// Whose notifier it is: the platform's (the default tenant's, [`NotifierOwner::default`]),
/// or a tenant's, which counts in its own series (`tenant` label), derives its notices'
/// `event_id` with its name ([`event_id_in`]), and runs its threads' store work as background
/// work of its own kind ([`attenuo_audit::BackgroundJob::Notify`]).
#[derive(Debug, Clone, Default)]
pub struct NotifierOwner {
    /// The tenant; `None` for the platform's notifier.
    pub tenant: Option<TenantId>,
    /// The tenant's counters of this notifier; `None` for the platform's.
    pub counters: Option<Arc<NotifyCounters>>,
}

impl NotifierOwner {
    fn job(&self) -> Option<attenuo_audit::BackgroundJob> {
        self.tenant
            .as_ref()
            .map(|_| attenuo_audit::BackgroundJob::Notify)
    }
}

/// What a tenant's notifier is started with besides its section: its owner, its signing
/// secret (read from the tenant's `secret_path`, through the files its tenants reload
/// checked), and the egress rule its client is built under.
pub struct TenantNotifier {
    /// The tenant and its counters.
    pub owner: NotifierOwner,
    /// The signing secret, at least `NOTIFY_SECRET_MIN_LEN` bytes.
    pub secret: zeroize::Zeroizing<Vec<u8>>,
    /// `[tenancy] egress_allow`, with the server's own listeners refused.
    pub egress: Egress,
}

impl std::fmt::Debug for TenantNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantNotifier")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

fn fmt(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// The JSON document for `a`. Only identifiers, names, times and the call hash: no token, no
/// argument values, no labels' content beyond the source tool names.
pub fn notice_json(kind: NoticeKind, event_id: &str, a: &Approval) -> Value {
    let user = &a.chain.originating_user;
    let mut v = json!({
        "type": kind.as_str(),
        "event_id": event_id,
        "approval_id": a.id,
        "decision_id": a.decision_id,
        "chain_id": a.chain_id,
        "server": a.server,
        "tool": a.tool,
        "call_hash": a.call_hash,
        "subject": user.subject,
        "issuer": user.issuer,
        "agent": a.chain.hops.last().map(|h| h.agent.0.as_str()),
        "chain_depth": a.chain.depth(),
        "requested_at": fmt(a.created_at),
        "expires_at": fmt(a.expires_at),
        "reason": reason_summary(a),
        "binding": crate::routes::approvals::binding_json(a),
    });
    if kind == NoticeKind::Decided {
        let decision = match a.state {
            ApprovalState::Granted | ApprovalState::Consumed => "grant",
            _ => "decline",
        };
        v["decision"] = json!(decision);
        if let Some(p) = &a.approver {
            v["decided_by"] = json!({ "subject": p.subject, "by": p.method.by() });
        }
        if let Some(t) = a.decided_at {
            v["decided_at"] = json!(fmt(t));
        }
    }
    v
}

/// One line on why the call waits: the sources of the run's untrusted results, at most three
/// by name, how many arguments matched one, and how many could not be checked.
pub fn reason_summary(a: &Approval) -> String {
    let mut sources: Vec<&str> = Vec::new();
    for l in &a.labels {
        if !sources.contains(&l.source.as_str()) {
            sources.push(&l.source);
        }
    }
    let mut s = String::from("a policy asks for approval of this call");
    if !sources.is_empty() {
        let shown = sources
            .iter()
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str("; the run read untrusted results from ");
        s.push_str(&shown);
        if sources.len() > 3 {
            s.push_str(&format!(" and {} more", sources.len() - 3));
        }
    }
    // By name: an argument has an entry for each result and kind it matches.
    let names = |unchecked: bool| {
        a.untrusted_args
            .iter()
            .filter(|u| (u.kind == UntrustedKind::Unreadable) == unchecked)
            .map(|u| u.arg.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    match names(false) {
        0 => {}
        1 => s.push_str("; 1 argument matches an untrusted result"),
        n => s.push_str(&format!("; {n} arguments match untrusted results")),
    }
    // Not "nothing found": it was not looked for.
    match names(true) {
        0 => {}
        1 => s.push_str("; 1 argument could not be checked and counts as untrusted"),
        n => s.push_str(&format!(
            "; {n} arguments could not be checked and count as untrusted"
        )),
    }
    match a.untrusted_args_left_out {
        0 => {}
        1 => s.push_str("; 1 more argument counts as untrusted and is not named here"),
        n => s.push_str(&format!(
            "; {n} more arguments count as untrusted and are not named here"
        )),
    }
    // Nor this: that the other arguments matched nothing says little then.
    if a.index_incomplete {
        s.push_str(
            "; the server did not check all that this run has read, so an argument may carry \
             untrusted text that is not named here",
        );
    }
    s
}

/// What a `lease.revoked` notice says about one revocation request: the top leases of what it
/// revoked, their chains, and the facts its `lease_revoke` audit record holds. Built by the
/// revocation routes ([`LeaseRevocation::tops`]) after the revocation and its record were
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRevocation {
    /// The tops of what was revoked, at most [`MAX_LEASE_NOTICE_IDS`]: for
    /// `POST /admin/leases/{id}/revoke` the lease named, for `POST /admin/leases/revoke` each
    /// matched lease whose parent this request did not revoke too (ordered by id). Every lease
    /// the request revoked is one of these or descends from one.
    pub lease_ids: Vec<LeaseId>,
    /// The chains (root leases) of `lease_ids`, de-duplicated, in the order first reached. It
    /// is not aligned with `lease_ids` by position: several tops can share one chain. A token
    /// is revoked when its chain contains one of `lease_ids`; a chain listed here only says
    /// which runs to ask about again (revoking a lease in the middle of a chain leaves its
    /// root and other branches valid).
    pub chain_ids: Vec<LeaseId>,
    /// More top leases matched than `lease_ids` lists.
    pub truncated: bool,
    /// The selector of `POST /admin/leases/revoke`, as its response and audit record show it
    /// (`{"user": ...}`, `{"chain_id": ...}`, `{"session_tag": ..., "chain_ids": [...]}`); `None`
    /// for a revocation of one lease by id.
    pub selector: Option<Value>,
    /// How many leases changed from unrevoked to revoked, descendants included.
    pub revoked: u64,
    /// The reason stored with the revocation.
    pub reason: String,
    /// When the leases were revoked: the `at` of the audit record.
    pub revoked_at: OffsetDateTime,
    /// The id of the `lease_revoke` audit record; `None` when it could not be written (the
    /// revocation stands, and the notice is still sent).
    pub audit_record_id: Option<uuid::Uuid>,
    /// The operator's name (`admin` for `[admin] token`).
    pub by: String,
    /// The operator's subject, as the audit record's `originating_subject` has it.
    pub by_subject: String,
    /// A random value drawn once for this request. Only [`event_key`](Self::event_key) uses
    /// it, and only when there is no audit record; it is never sent.
    pub nonce: uuid::Uuid,
}

impl LeaseRevocation {
    /// What names this revocation for [`event_id_for`]: the audit record id, unique per
    /// request. Without a record: `revoked`, the top leases, the revocation time and
    /// [`nonce`](Self::nonce), which is drawn once per request, so two requests never share
    /// an id even with the same tops at the same instant. [`Notice::lease_revoked`] calls this
    /// once and the outbox stores the result, so retries and restarts keep the id.
    pub fn event_key(&self) -> String {
        match &self.audit_record_id {
            Some(id) => id.to_string(),
            None => {
                let leases: Vec<&str> = self.lease_ids.iter().map(|l| l.0.as_str()).collect();
                format!(
                    "revoked={};{}@{};{}",
                    self.revoked,
                    leases.join(","),
                    self.revoked_at.unix_timestamp_nanos(),
                    self.nonce
                )
            }
        }
    }

    /// The top leases of a revocation that changed `revoked` and matched `matched` (both as
    /// the store returned them; `matched` ordered by id), with their chains, read from
    /// `store`. A matched lease is a top when its parent is not among `revoked`: then no
    /// other match of this request covers it. At most [`MAX_LEASE_NOTICE_IDS`] are listed;
    /// the walk stops as soon as one more is found, and sets `truncated`.
    ///
    /// Parents are read in batches
    /// ([`LeaseTree::parents`](attenuo_audit::LeaseTree::parents)), so `n` matches cost
    /// about `n / 200` queries, and each chain root a few more per level of delegation for
    /// all tops at once. It runs after the revocation committed and takes no write gate. A
    /// lease or chain that cannot be read is logged and left out; nothing here fails the
    /// revocation.
    pub fn tops(
        store: &dyn TenantServerStore,
        matched: &[LeaseId],
        revoked: &[LeaseId],
    ) -> (Vec<LeaseId>, Vec<LeaseId>, bool) {
        let changed: HashSet<&LeaseId> = revoked.iter().collect();
        let mut tops = Vec::new();
        let mut truncated = false;
        'walk: for chunk in matched.chunks(TOPS_PER_READ) {
            let refs: Vec<&LeaseId> = chunk.iter().collect();
            let parents = match store.parents(&refs) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, leases = chunk.len(), "[leases.notify] could not read revoked leases: left out of the notice");
                    continue;
                }
            };
            for m in chunk {
                // A lease the store no longer knows counts as a top: nothing covers it.
                let parent = parents.get(m).cloned().flatten();
                if parent.is_some_and(|p| changed.contains(&p)) {
                    continue;
                }
                if tops.len() == MAX_LEASE_NOTICE_IDS {
                    truncated = true;
                    break 'walk;
                }
                tops.push(m.clone());
            }
        }
        let chains = chain_roots(store, &tops);
        (tops, chains, truncated)
    }
}

/// Matches whose parents [`LeaseRevocation::tops`] reads per call to the store. A cap of
/// [`MAX_LEASE_NOTICE_IDS`] tops seldom needs more than the first read.
const TOPS_PER_READ: usize = 200;

/// The root of the chain of each of `leases` (its topmost ancestor, which is the audit
/// records' `chain_id`), each root once, in the order first reached. All leases climb one
/// level per batched read ([`LeaseTree::parents`](attenuo_audit::LeaseTree::parents)), so
/// the cost is the chain depth times a few queries, not one query per hop per lease. A lease
/// whose chain cannot be read is logged and left out.
fn chain_roots(store: &dyn TenantServerStore, leases: &[LeaseId]) -> Vec<LeaseId> {
    // Each lease's current position on its way up, and the ids already passed (a cycle no
    // real tree has stops where it closes).
    let mut at: Vec<Option<LeaseId>> = leases.iter().cloned().map(Some).collect();
    let mut seen: Vec<HashSet<LeaseId>> =
        leases.iter().map(|l| HashSet::from([l.clone()])).collect();
    let mut root: Vec<Option<LeaseId>> = vec![None; leases.len()];
    loop {
        let climbing: Vec<&LeaseId> = {
            let mut set: Vec<&LeaseId> = at.iter().flatten().collect();
            set.sort();
            set.dedup();
            set
        };
        if climbing.is_empty() {
            break;
        }
        let parents = match store.parents(&climbing) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "[leases.notify] could not read the chains of revoked leases: left out of the notice");
                return Vec::new();
            }
        };
        for i in 0..leases.len() {
            let Some(cur) = at[i].take() else { continue };
            match parents.get(&cur) {
                Some(Some(p)) if seen[i].insert(p.clone()) => at[i] = Some(p.clone()),
                // A root, a parent the store no longer knows, or a cycle: the top reached.
                _ => root[i] = Some(cur),
            }
        }
    }
    let mut chains: Vec<LeaseId> = Vec::new();
    for r in root.into_iter().flatten() {
        if !chains.contains(&r) {
            chains.push(r);
        }
    }
    chains
}

/// The `lease.revoked` document for `r`. Only lease ids, the selector as the audit record
/// shows it, a count, the reason, a time, the record id and the operator: no token, no
/// secret, no raw session id. The reason and the selector's `user` and `chain_id` are cut by
/// [`cap_notice_text`].
pub fn lease_notice_json(event_id: &str, r: &LeaseRevocation) -> Value {
    json!({
        "type": NoticeKind::LeaseRevoked.as_str(),
        "event_id": event_id,
        "lease_ids": r.lease_ids,
        "chain_ids": r.chain_ids,
        "truncated": r.truncated,
        "selector": cap_selector(&r.selector),
        "revoked": r.revoked,
        "reason": cap_notice_text(&r.reason),
        "revoked_at": fmt(r.revoked_at),
        "audit_record_id": r.audit_record_id,
        "by": r.by,
        "by_subject": r.by_subject,
    })
}

/// HMAC-SHA-256 of `msg` under `secret`, hex.
pub fn hmac_hex(secret: &[u8], msg: &[u8]) -> String {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret);
    hex::encode(aws_lc_rs::hmac::sign(&key, msg).as_ref())
}

/// The [`SIGNATURE_HEADER`] value: `t=<timestamp>,v1=<hex HMAC-SHA-256 of "<timestamp>.<body>">`.
/// The timestamp is signed so that a receiver can refuse an old request replayed to it.
pub fn signature(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    let mut msg = format!("{timestamp}.").into_bytes();
    msg.extend_from_slice(body);
    format!("t={timestamp},v1={}", hmac_hex(secret, &msg))
}

/// `POST` each notice as JSON, signed.
pub struct WebhookNotify {
    client: reqwest::Client,
    url: String,
    /// For log lines: the URL's host only, since a path or query may carry a credential.
    host: String,
    headers: reqwest::header::HeaderMap,
    /// Zeroed when the notifier is dropped.
    secret: zeroize::Zeroizing<Vec<u8>>,
    /// A tenant's notifier: the egress rule its client was built under, bound to the URL's
    /// origin, and that each request's URL is checked against first.
    egress: Option<ClientEgress>,
}

impl std::fmt::Debug for WebhookNotify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookNotify")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl WebhookNotify {
    /// `headers` are name and value pairs, already read from the environment. For
    /// `[approvals.notify]`; [`new_for`](Self::new_for) names another section in its errors.
    ///
    /// # Errors
    ///
    /// When `url` does not parse, when a header name or value is not valid in HTTP, or when the
    /// HTTP client cannot be built (its TLS backend fails to start).
    pub fn new(
        url: &str,
        headers: &[(String, String)],
        secret: Vec<u8>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        Self::new_for(NoticeStream::Approvals, url, headers, secret, timeout)
    }

    /// [`new`](Self::new) for the notifier `stream`, whose section its errors name.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn new_for(
        stream: NoticeStream,
        url: &str,
        headers: &[(String, String)],
        secret: Vec<u8>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let parsed = reqwest::Url::parse(url)?;
        let host = parsed.host_str().unwrap_or_default().to_string();
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())?;
            let mut value = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                anyhow::anyhow!(
                    "{} headers: the value for {name} is not a valid header value",
                    stream.section()
                )
            })?;
            value.set_sensitive(true);
            map.insert(name, value);
        }
        let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Webhook)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        let client = crate::config::direct_to_loopback(client, url).build()?;
        Ok(Self {
            client,
            url: url.to_string(),
            host,
            headers: map,
            secret: zeroize::Zeroizing::new(secret),
            egress: None,
        })
    }

    /// A tenant's webhook (no extra header: a tenant's file names none): as
    /// [`new_for`](Self::new_for), with the client built under `egress` bound to the URL's
    /// origin ([`Egress::for_urls`], [`ClientEgress::apply`]: its resolver, no redirect, no
    /// proxy, and no connection to one of the server's own listeners), and each request's
    /// URL checked first ([`ClientEgress::check_target`]).
    ///
    /// # Errors
    ///
    /// As [`new_for`](Self::new_for), and when `egress` refuses the URL.
    pub fn for_tenant(
        stream: NoticeStream,
        tenant: &str,
        url: &str,
        secret: zeroize::Zeroizing<Vec<u8>>,
        timeout: Duration,
        egress: Egress,
    ) -> anyhow::Result<Self> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|_| anyhow::anyhow!("{} url does not parse", stream.section()))?;
        let host = parsed.host_str().unwrap_or_default().to_string();
        let egress = egress
            .for_urls(tenant, [&parsed])
            .map_err(|why| anyhow::anyhow!("{} url: {why}: {}", stream.section(), why.detail()))?;
        let client = egress
            .apply(attenuo_tls::http_client_builder(attenuo_tls::Peer::Webhook).timeout(timeout))
            .build()?;
        Ok(Self {
            client,
            url: url.to_string(),
            host,
            headers: reqwest::header::HeaderMap::new(),
            secret,
            egress: Some(egress),
        })
    }
}

/// Whether notices to `url` would travel unencrypted to another host: an `http` URL (in any
/// letter case, as the URL parser reads the scheme) whose host is not `localhost` or a
/// loopback address (SR-96).
fn plain_http_off_loopback(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback());
    url.scheme() == "http" && !loopback
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[async_trait]
impl Deliver<Notice> for WebhookNotify {
    async fn deliver(&self, n: &Notice) -> Result<(), String> {
        if let Some(e) = &self.egress {
            let url = reqwest::Url::parse(&self.url)
                .map_err(|_| format!("the url of {} does not parse", self.host))?;
            // The reason is in the platform's log (`ClientEgress::check_target`).
            e.check_target(&url).map_err(|why| why.to_string())?;
        }
        let sig = signature(&self.secret, unix_now(), &n.body);
        let resp = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(EVENT_HEADER, n.kind.as_str())
            .header(EVENT_ID_HEADER, &n.event_id)
            .header(SIGNATURE_HEADER, sig)
            .body(n.body.clone())
            .send()
            .await
            // The URL is left out of the error: its path or query may hold a credential. A
            // refusal by the egress rule shows only as that, whatever its reason.
            .map_err(|e| match crate::tenancy::egress::refusal_in(&e) {
                Some(r) => format!("request to {} failed: {r}", self.host),
                None => format!("request to {} failed: {}", self.host, e.without_url()),
            })?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("{} answered {status}", self.host))
        }
    }
}

/// The deliverer and queue limits `cfg` sets for the notifier `stream`, its secret and header
/// values read from the environment. Shared by both notifiers, so both start, and fail to
/// start, the same way.
///
/// # Errors
///
/// When `cfg` does not validate, when the signing secret's variable is unset or holds fewer
/// than `NOTIFY_SECRET_MIN_LEN` bytes, when a header's variable is unset, or when the webhook
/// client cannot be built ([`WebhookNotify::new`]). The message names the section and the
/// variable, never its value.
fn webhook_from_config<K: NotifyTarget>(
    stream: NoticeStream,
    cfg: &NotifySection<K>,
) -> anyhow::Result<(WebhookNotify, SinkLimits)> {
    cfg.validate()?;
    let section = stream.section();
    if cfg.secret_path.is_some() {
        anyhow::bail!(
            "{section} secret_path is for a tenant's file; the platform's notifier reads its \
             signing secret from the environment variable secret_env names"
        );
    }
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let secret = env(&cfg.secret_env).ok_or_else(|| {
        anyhow::anyhow!(
            "{section} the signing secret is not set: put at least \
             {NOTIFY_SECRET_MIN_LEN} bytes in the environment variable {}",
            cfg.secret_env
        )
    })?;
    if secret.len() < NOTIFY_SECRET_MIN_LEN {
        anyhow::bail!(
            "{section} the signing secret in {} is shorter than {NOTIFY_SECRET_MIN_LEN} bytes",
            cfg.secret_env
        );
    }
    let mut headers = Vec::new();
    for (name, var) in &cfg.headers {
        let value = env(var).ok_or_else(|| {
            anyhow::anyhow!(
                "{section} headers: {name} names the environment variable {var}, which is not set"
            )
        })?;
        headers.push((name.clone(), value));
    }
    let deliver = WebhookNotify::new_for(
        stream,
        &cfg.url,
        &headers,
        secret.into_bytes(),
        Duration::from_secs(cfg.timeout_seconds),
    )?;
    if plain_http_off_loopback(&cfg.url) {
        tracing::warn!(
            host = %deliver.host,
            "{section} url is plain http to a host other than loopback: notifications travel \
             unencrypted"
        );
    }
    Ok((deliver, limits_of(cfg)))
}

/// The queue limits `cfg` sets.
fn limits_of<K: NotifyTarget>(cfg: &NotifySection<K>) -> SinkLimits {
    SinkLimits {
        capacity: cfg.queue_capacity,
        max_lag: Duration::from_secs(cfg.max_lag_seconds),
        backoff: Backoff {
            initial: Duration::from_millis(cfg.initial_backoff_ms),
            max: Duration::from_secs(cfg.max_backoff_seconds),
        },
    }
}

/// The deliverer and queue limits of a tenant's notifier `stream`: `cfg` from its file,
/// checked again, with the secret and egress rule of `t`. Nothing of the platform's
/// environment is read.
///
/// # Errors
///
/// When `cfg` does not validate as a tenant's ([`NotifySection::validate_for_tenant`]: its
/// bounds and URL rule hold here whoever calls), names environment variables (`headers`),
/// or the secret is shorter than `NOTIFY_SECRET_MIN_LEN` bytes, or as
/// [`WebhookNotify::for_tenant`].
fn webhook_for_tenant<K: NotifyTarget>(
    stream: NoticeStream,
    cfg: &NotifySection<K>,
    t: &TenantNotifier,
) -> anyhow::Result<(WebhookNotify, SinkLimits)> {
    cfg.validate_for_tenant()?;
    let section = stream.section();
    if !cfg.headers.is_empty() {
        anyhow::bail!("{section} headers names environment variables, which are the platform's");
    }
    if t.secret.len() < NOTIFY_SECRET_MIN_LEN {
        anyhow::bail!("{section} the signing secret is shorter than {NOTIFY_SECRET_MIN_LEN} bytes");
    }
    let deliver = WebhookNotify::for_tenant(
        stream,
        t.owner.tenant.as_ref().map_or("", TenantId::as_str),
        &cfg.url,
        t.secret.clone(),
        Duration::from_secs(cfg.timeout_seconds),
        t.egress.clone(),
    )?;
    Ok((deliver, limits_of(cfg)))
}

/// One notifier's delivery: its queue, with the outbox hook, and the emitter that stores and
/// queues its notices. Started with the backlog a restart left (see the module docs).
#[derive(Debug)]
struct Channel {
    queue: Queue<Notice>,
    emit: Emitter,
}

impl Channel {
    #[allow(clippy::too_many_arguments)]
    fn start(
        stream: NoticeStream,
        deliver: Box<dyn Deliver<Notice>>,
        limits: SinkLimits,
        max_attempts: u32,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<&crate::cluster::Workers>,
        owner: NotifierOwner,
    ) -> anyhow::Result<Self> {
        let job = owner.job();
        let as_job = |f: &dyn Fn() -> Backlog| match job {
            Some(job) => job.run(f),
            None => f(),
        };
        // Gated, nothing is read now (the node may not lead): each term reads the outbox when
        // it begins (`OutboxSettle::begin_term`).
        let backlog = Arc::new(match gate {
            Some(_) => Backlog::default(),
            None => as_job(&|| backlog_at_start(stream, store.as_ref())),
        });
        let settle = OutboxSettle {
            stream,
            store: store.clone() as Arc<dyn NoticeOutbox>,
            metrics: metrics.clone(),
            own: owner.counters.clone(),
            backlog: backlog.clone(),
            clock: clock.clone(),
            sweep_every: sweep_every(),
        };
        let queue = Queue::start_owned(
            deliver,
            limits,
            stream.role(max_attempts),
            metrics.clone(),
            Some(Box::new(settle)),
            QueueOwner {
                counters: owner.counters.clone(),
                job,
                quiet: false,
                tenant: owner.tenant.as_ref().map(ToString::to_string),
            },
        )?;
        if let Some(g) = gate {
            queue.gate(g.clone());
        }
        let emit = Emitter {
            stream,
            queue: queue.handle(),
            store,
            metrics,
            clock,
            backlog,
            gated: gate.is_some(),
            owner,
        };
        if gate.is_none() {
            emit.as_job(|| count_open(&emit));
        }
        Ok(Self { queue, emit })
    }

    /// The channel of a notifier that could not start: no thread, and its backlog drains for
    /// good, so each notice is stored in the outbox and never queued. The notifier started
    /// later reads every open row of its own ([`backlog_at_start`], or each term's read).
    #[allow(clippy::too_many_arguments)]
    fn held(
        stream: NoticeStream,
        limits: SinkLimits,
        max_attempts: u32,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gated: bool,
        owner: NotifierOwner,
    ) -> Self {
        let backlog = Arc::new(Backlog {
            draining: AtomicBool::new(true),
            ..Backlog::default()
        });
        let queue = Queue::unstarted(
            limits,
            stream.role(max_attempts),
            metrics.clone(),
            None,
            QueueOwner {
                counters: owner.counters.clone(),
                job: owner.job(),
                quiet: false,
                tenant: owner.tenant.as_ref().map(ToString::to_string),
            },
        );
        let emit = Emitter {
            stream,
            queue: queue.handle(),
            store,
            metrics,
            clock,
            backlog,
            gated,
            owner,
        };
        // The gauge the outbox's cap is checked by starts from the table.
        emit.as_job(|| count_open(&emit));
        Self { queue, emit }
    }
}

/// The shortest time between two sweeps of a notifier started on this thread
/// ([`OUTBOX_SWEEP_EVERY`]; a test may set a shorter one for its thread).
fn sweep_every() -> Duration {
    #[cfg(test)]
    if let Some(d) = TEST_SWEEP_EVERY.with(std::cell::Cell::get) {
        return d;
    }
    OUTBOX_SWEEP_EVERY
}

#[cfg(test)]
thread_local! {
    /// A shorter [`OUTBOX_SWEEP_EVERY`] for the notifiers this thread starts.
    pub(crate) static TEST_SWEEP_EVERY: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// The open notices a tenant's notifier keeps at most ([`TENANT_OUTBOX_OPEN_MAX`]; a test
/// may set a lower one for its thread).
fn open_max() -> u64 {
    #[cfg(test)]
    if let Some(max) = TEST_OPEN_MAX.with(std::cell::Cell::get) {
        return max;
    }
    TENANT_OUTBOX_OPEN_MAX
}

#[cfg(test)]
thread_local! {
    /// A lower [`TENANT_OUTBOX_OPEN_MAX`] for the notices this thread stores.
    pub(crate) static TEST_OPEN_MAX: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// What `/readyz` and the status of a notifier that could not start say: no path, no error
/// text, nothing of the tenant's files.
const HELD_ERROR: &str = "not started: its notices are stored and wait for it to start";

/// The status of a held notifier ([`Channel::held`]): degraded, at once.
fn held_status(mut s: SinkStatus) -> SinkStatus {
    s.degraded = true;
    s.last_error = Some(HELD_ERROR.to_owned());
    s
}

/// Pending approvals by when they expire.
#[derive(Debug, Default)]
struct WatchState {
    due: BTreeSet<(Instant, String)>,
    at: HashMap<String, Instant>,
    stop: bool,
}

/// The watched approvals, on `clock`: due times are its [`Clock::now`] instants. The
/// revocation notifier uses one with nothing in it, for its pruning loop and its stop.
#[derive(Debug)]
struct Watch {
    st: Mutex<WatchState>,
    wake: Condvar,
    clock: Arc<dyn Clock>,
}

impl Watch {
    fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            st: Mutex::default(),
            wake: Condvar::new(),
            clock,
        }
    }

    /// When to look at an approval that expires at `expires_at`.
    fn due_at(&self, expires_at: OffsetDateTime) -> Instant {
        let left = expires_at - self.clock.now_utc();
        let left = Duration::try_from(left).unwrap_or(Duration::ZERO);
        self.clock.now() + left + EXPIRY_GRACE
    }

    /// Wake [`next_due`](Self::next_due) to read the clock again. Taking the lock first
    /// means a watcher that read the clock before it moved is already waiting, so it is woken.
    fn poke(&self) {
        drop(self.st.lock().unwrap_or_else(|e| e.into_inner()));
        self.wake.notify_all();
    }

    /// Look at `id` again at `when`. `false` when the watcher is full. A stopped watcher
    /// keeps nothing (a held or stopped notifier's: the next one reads the pending approvals
    /// from the store).
    fn add(&self, id: &str, when: Instant) -> bool {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.stop {
            return true;
        }
        if let Some(old) = st.at.remove(id) {
            st.due.remove(&(old, id.to_string()));
        } else if st.at.len() >= MAX_WATCHED {
            return false;
        }
        st.at.insert(id.to_string(), when);
        st.due.insert((when, id.to_string()));
        drop(st);
        self.wake.notify_all();
        true
    }

    fn remove(&self, id: &str) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = st.at.remove(id) {
            st.due.remove(&(old, id.to_string()));
        }
    }

    fn stop(&self) {
        self.st.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
        self.wake.notify_all();
    }

    /// Forget every watched id (a new term reads the pending approvals again).
    fn clear(&self) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        st.due.clear();
        st.at.clear();
    }

    /// Wait up to `d` (real time) or until stopped; true when stopped.
    fn idle(&self, d: Duration) -> bool {
        let st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.stop {
            return true;
        }
        self.wake
            .wait_timeout(st, d)
            .unwrap_or_else(|e| e.into_inner())
            .0
            .stop
    }

    /// Wait for the next due id, or until `until`.
    fn next_due(&self, until: Instant) -> Next {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if st.stop {
                return Next::Stop;
            }
            let now = self.clock.now();
            let wake_at = match st.due.first().cloned() {
                Some((when, id)) if when <= now => {
                    st.due.remove(&(when, id.clone()));
                    st.at.remove(&id);
                    return Next::Due(id);
                }
                Some((when, _)) => when.min(until),
                None => until,
            };
            if wake_at <= now {
                return Next::Timeout;
            }
            st = self
                .wake
                .wait_timeout(st, wake_at - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// What [`Watch::next_due`] waited for.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Due(String),
    Timeout,
    Stop,
}

/// The producer end: what the pipeline and the approval routes call. Cheap to clone.
#[derive(Debug, Clone)]
pub struct NotifierHandle {
    emit: Emitter,
    watch: Arc<Watch>,
}

impl NotifierHandle {
    /// `a` was just stored as pending: store and queue `approval.pending`, and watch for its
    /// expiry. Writes one outbox row; never waits on the receiver.
    pub fn pending(&self, a: &Approval) {
        self.emit.emit(self.emit.notice(NoticeKind::Pending, a));
        if !self.watch.add(&a.id, self.watch.due_at(a.expires_at)) {
            self.emit.counters().dropped();
            tracing::warn!(
                approval = %a.id,
                max = MAX_WATCHED,
                "[approvals.notify] too many pending approvals watched: this one gets no \
                 approval.expired notice"
            );
        }
    }

    /// `a` was just granted or declined: store and queue `approval.decided`.
    pub fn decided(&self, a: &Approval) {
        self.watch.remove(&a.id);
        self.emit.emit(self.emit.notice(NoticeKind::Decided, a));
    }
}

/// A running notifier: the queue, its delivery thread and the expiry watcher.
#[derive(Debug)]
pub struct ApprovalNotifier {
    queue: Queue<Notice>,
    emit: Emitter,
    watch: Arc<Watch>,
    watcher: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// It could not start (`held`).
    held: bool,
}

impl ApprovalNotifier {
    /// Validate `cfg`, read its secret and headers from the environment, and start.
    ///
    /// # Errors
    ///
    /// When `cfg` does not validate, when the signing secret's variable is unset or holds fewer
    /// than `NOTIFY_SECRET_MIN_LEN` bytes, when a header's variable is unset, when the webhook
    /// client cannot be built ([`WebhookNotify::new`]), or as [`with_deliver`](Self::with_deliver).
    /// The message names the variable, never its value.
    pub fn start(
        cfg: &NotifySection<ForApprovals>,
        metrics: Arc<Metrics>,
        leases: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        let (deliver, limits) = webhook_from_config(NoticeStream::Approvals, cfg)?;
        let host = deliver.host.clone();
        let retention = Duration::from_secs(cfg.outbox_retention_seconds);
        let n = Self::with_deliver(
            Box::new(deliver),
            limits,
            cfg.max_attempts,
            retention,
            metrics,
            leases,
            clock,
            gate,
        )?;
        tracing::info!(host = %host, capacity = cfg.queue_capacity, "[approvals.notify] notifying a webhook of approvals");
        Ok(n)
    }

    /// The approval notifier of a tenant other than the default, from its file's section:
    /// its secret and egress rule from `t` ([`TenantNotifier`]), its notices read from and
    /// stored in `leases`, the tenant's handle on the lease store, so it reads, settles and
    /// prunes the tenant's rows only, after a restart or a takeover too.
    ///
    /// # Errors
    ///
    /// As [`start`](Self::start), but nothing of the environment is read.
    pub fn start_for_tenant(
        cfg: &NotifySection<ForApprovals>,
        t: TenantNotifier,
        metrics: Arc<Metrics>,
        leases: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        let (deliver, limits) = webhook_for_tenant(NoticeStream::Approvals, cfg, &t)?;
        let host = deliver.host.clone();
        let tenant = t
            .owner
            .tenant
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let n = Self::with_deliver_owned(
            Box::new(deliver),
            limits,
            cfg.max_attempts,
            Duration::from_secs(cfg.outbox_retention_seconds),
            metrics,
            leases,
            clock,
            gate,
            t.owner,
        )?;
        tracing::info!(tenant = %tenant, host = %host, capacity = cfg.queue_capacity, "[approvals.notify] a tenant's notifier notifies a webhook of approvals");
        Ok(n)
    }

    /// Start with any deliverer (tests). Hands the delivery thread the outbox rows still open
    /// and watches the approvals still pending (see the module docs), then returns. With a
    /// `gate`, nothing is read now: each term the node leads reads them when it begins, and
    /// work queued in one term is never done in another ([`crate::cluster::Workers`]).
    ///
    /// # Errors
    ///
    /// When the delivery thread or the expiry watcher thread cannot be spawned.
    #[allow(clippy::too_many_arguments)]
    pub fn with_deliver(
        deliver: Box<dyn Deliver<Notice>>,
        limits: SinkLimits,
        max_attempts: u32,
        outbox_retention: Duration,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        Self::with_deliver_owned(
            deliver,
            limits,
            max_attempts,
            outbox_retention,
            metrics,
            store,
            clock,
            gate,
            NotifierOwner::default(),
        )
    }

    /// [`with_deliver`](Self::with_deliver) for the notifier of `owner` ([`NotifierOwner`]).
    ///
    /// # Errors
    ///
    /// As [`with_deliver`](Self::with_deliver).
    #[allow(clippy::too_many_arguments)]
    pub fn with_deliver_owned(
        deliver: Box<dyn Deliver<Notice>>,
        limits: SinkLimits,
        max_attempts: u32,
        outbox_retention: Duration,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
        owner: NotifierOwner,
    ) -> anyhow::Result<Self> {
        let Channel { queue, emit } = Channel::start(
            NoticeStream::Approvals,
            deliver,
            limits,
            max_attempts,
            metrics,
            store,
            clock.clone(),
            gate.as_ref(),
            owner,
        )?;
        let watch = Arc::new(Watch::new(clock));
        if gate.is_none() {
            emit.as_job(|| watch_pending(&emit, &watch, outbox_retention));
        }
        let (w, e) = (watch.clone(), emit.clone());
        let watcher = std::thread::Builder::new()
            .name("attenuo-approval-expiry".into())
            // The server's own thread: gated, each step runs in the term it began in, and a
            // new term reads the pending approvals again (`maintain`).
            .spawn(move || {
                e.as_job(|| {
                    maintain(
                        &w,
                        &e,
                        outbox_retention,
                        gate.as_ref(),
                        |w, e| {
                            w.clear();
                            watch_pending(e, w, outbox_retention);
                        },
                        expire_if_pending,
                    );
                });
            })?;
        Ok(Self {
            queue,
            emit,
            watch,
            watcher: Mutex::new(Some(watcher)),
            held: false,
        })
    }

    /// A tenant's approval notifier that could not start: it runs no thread and delivers
    /// nothing, but stores every notice in the outbox, so the notifier started later (the
    /// next reconcile, [`crate::tenancy::workers`]) delivers them. Its status is degraded.
    pub(crate) fn held(
        cfg: &NotifySection<ForApprovals>,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gated: bool,
        owner: NotifierOwner,
    ) -> Self {
        let Channel { queue, emit } = Channel::held(
            NoticeStream::Approvals,
            limits_of(cfg),
            cfg.max_attempts,
            metrics,
            store,
            clock.clone(),
            gated,
            owner,
        );
        let watch = Arc::new(Watch::new(clock));
        watch.stop();
        Self {
            queue,
            emit,
            watch,
            watcher: Mutex::new(None),
            held: true,
        }
    }

    /// Whether it could not start (`held`).
    pub(crate) fn is_held(&self) -> bool {
        self.held
    }

    /// A producer end for the pipeline and the approval routes.
    pub fn handle(&self) -> NotifierHandle {
        NotifierHandle {
            emit: self.emit.clone(),
            watch: self.watch.clone(),
        }
    }

    /// Queue depth, lag and failures of delivery, which `/readyz` reports. Degraded when it
    /// could not start (`held`).
    pub fn status(&self) -> SinkStatus {
        let s = self.queue.status();
        if self.held {
            held_status(s)
        } else {
            s
        }
    }

    /// Stop watching, then deliver what is queued until `grace` has passed. Blocks.
    pub fn shutdown(&self, grace: Duration) {
        self.shutdown_by(crate::sink::instant_after(Instant::now(), grace));
    }

    /// [`shutdown`](Self::shutdown) by `until`, returning by then: a thread still busy then
    /// (a request in flight) is left to end on its own.
    pub(crate) fn shutdown_by(&self, until: Instant) {
        self.stop_by(until);
        if let Some(t) = self.watcher.lock().ok().and_then(|mut t| t.take()) {
            crate::sink::join_by(t, until);
        }
        self.queue.shutdown_by(until);
    }

    /// Begin a stop that delivers what is queued until `until`, without waiting.
    pub(crate) fn stop_by(&self, until: Instant) {
        self.watch.stop();
        self.queue.stop_at(until);
    }

    /// Stop at once, waiting for nothing (a tenant served no more, or whose section
    /// changed): what is queued stays open in the outbox, and is delivered by the next
    /// notifier of the tenant that runs. The threads end on their own.
    pub fn stop_now(&self) {
        self.watch.stop();
        self.queue.stop_now();
    }

    /// Tests: whether the delivery thread has ended (after a stop).
    #[cfg(test)]
    pub(crate) fn delivery_ended(&self) -> bool {
        self.queue.thread_ended()
    }

    /// Have the expiry watcher read its clock again now. For tests that move a
    /// [`attenuo_core::ManualClock`] forward: the watcher otherwise sleeps until the next
    /// expiry as the real time goes, so a jump of the clock is seen only then.
    pub fn clock_advanced(&self) {
        self.watch.poke();
    }

    /// Whether the delivery thread is still reading a restart's backlog from the outbox.
    #[cfg(test)]
    fn draining(&self) -> bool {
        self.emit.backlog.is_draining()
    }

    /// Tests: whether the delivery thread has begun the term `term` and read through the rows
    /// open when it began (`OutboxSettle::begin_term`). A row stored without being queued after
    /// this is read only at the next sweep or the next term.
    #[cfg(all(test, feature = "postgres"))]
    pub(crate) fn drained_in_term(&self, term: (u64, u64)) -> bool {
        // `begin_term` sets the term and starts the drain under the cursor's lock, so a term
        // seen here with no drain running is one whose first read is through.
        let begun = self.emit.backlog.lock().term == Some(term);
        begun && !self.emit.backlog.is_draining()
    }
}

impl Drop for ApprovalNotifier {
    fn drop(&mut self) {
        self.watch.stop();
    }
}

/// A running revocation notifier (`[leases.notify]`): the queue, its delivery thread and a
/// thread that prunes its outbox rows. The revocation routes call [`revoked`](Self::revoked).
#[derive(Debug)]
pub struct LeaseNotifier {
    queue: Queue<Notice>,
    emit: Emitter,
    /// Never holds an id: its loop prunes the outbox and stops with it.
    watch: Arc<Watch>,
    pruner: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// It could not start (`held`).
    held: bool,
}

impl LeaseNotifier {
    /// Validate `cfg`, read its secret and headers from the environment, and start, as
    /// [`ApprovalNotifier::start`] does.
    ///
    /// # Errors
    ///
    /// As [`ApprovalNotifier::start`], the messages naming `[leases.notify]`.
    pub fn start(
        cfg: &LeaseNotifySection,
        metrics: Arc<Metrics>,
        leases: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        let (deliver, limits) = webhook_from_config(NoticeStream::Leases, cfg)?;
        let host = deliver.host.clone();
        let retention = Duration::from_secs(cfg.outbox_retention_seconds);
        let n = Self::with_deliver(
            Box::new(deliver),
            limits,
            cfg.max_attempts,
            retention,
            metrics,
            leases,
            clock,
            gate,
        )?;
        tracing::info!(host = %host, capacity = cfg.queue_capacity, "[leases.notify] notifying a webhook of lease revocations");
        Ok(n)
    }

    /// The revocation notifier of a tenant other than the default, as
    /// [`ApprovalNotifier::start_for_tenant`].
    ///
    /// # Errors
    ///
    /// As [`ApprovalNotifier::start_for_tenant`], the messages naming `[leases.notify]`.
    pub fn start_for_tenant(
        cfg: &LeaseNotifySection,
        t: TenantNotifier,
        metrics: Arc<Metrics>,
        leases: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        let (deliver, limits) = webhook_for_tenant(NoticeStream::Leases, cfg, &t)?;
        let host = deliver.host.clone();
        let tenant = t
            .owner
            .tenant
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let n = Self::with_deliver_owned(
            Box::new(deliver),
            limits,
            cfg.max_attempts,
            Duration::from_secs(cfg.outbox_retention_seconds),
            metrics,
            leases,
            clock,
            gate,
            t.owner,
        )?;
        tracing::info!(tenant = %tenant, host = %host, capacity = cfg.queue_capacity, "[leases.notify] a tenant's notifier notifies a webhook of lease revocations");
        Ok(n)
    }

    /// Start with any deliverer (tests). Hands the delivery thread the outbox rows of this
    /// notifier still open, then returns; with a `gate`, as
    /// [`ApprovalNotifier::with_deliver`].
    ///
    /// # Errors
    ///
    /// When the delivery thread or the pruning thread cannot be spawned.
    #[allow(clippy::too_many_arguments)]
    pub fn with_deliver(
        deliver: Box<dyn Deliver<Notice>>,
        limits: SinkLimits,
        max_attempts: u32,
        outbox_retention: Duration,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
    ) -> anyhow::Result<Self> {
        Self::with_deliver_owned(
            deliver,
            limits,
            max_attempts,
            outbox_retention,
            metrics,
            store,
            clock,
            gate,
            NotifierOwner::default(),
        )
    }

    /// [`with_deliver`](Self::with_deliver) for the notifier of `owner` ([`NotifierOwner`]).
    ///
    /// # Errors
    ///
    /// As [`with_deliver`](Self::with_deliver).
    #[allow(clippy::too_many_arguments)]
    pub fn with_deliver_owned(
        deliver: Box<dyn Deliver<Notice>>,
        limits: SinkLimits,
        max_attempts: u32,
        outbox_retention: Duration,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
        owner: NotifierOwner,
    ) -> anyhow::Result<Self> {
        let Channel { queue, emit } = Channel::start(
            NoticeStream::Leases,
            deliver,
            limits,
            max_attempts,
            metrics,
            store,
            clock.clone(),
            gate.as_ref(),
            owner,
        )?;
        let watch = Arc::new(Watch::new(clock));
        let (w, e) = (watch.clone(), emit.clone());
        let pruner = std::thread::Builder::new()
            .name("attenuo-lease-notify-prune".into())
            // As the approval watcher: gated, each step in the term it began in.
            .spawn(move || {
                e.as_job(|| {
                    maintain(
                        &w,
                        &e,
                        outbox_retention,
                        gate.as_ref(),
                        |_, _| {},
                        |_, _, _| {},
                    );
                });
            })?;
        Ok(Self {
            queue,
            emit,
            watch,
            pruner: Mutex::new(Some(pruner)),
            held: false,
        })
    }

    /// A tenant's revocation notifier that could not start, as [`ApprovalNotifier::held`].
    pub(crate) fn held(
        cfg: &LeaseNotifySection,
        metrics: Arc<Metrics>,
        store: Arc<dyn TenantServerStore>,
        clock: Arc<dyn Clock>,
        gated: bool,
        owner: NotifierOwner,
    ) -> Self {
        let Channel { queue, emit } = Channel::held(
            NoticeStream::Leases,
            limits_of(cfg),
            cfg.max_attempts,
            metrics,
            store,
            clock.clone(),
            gated,
            owner,
        );
        let watch = Arc::new(Watch::new(clock));
        watch.stop();
        Self {
            queue,
            emit,
            watch,
            pruner: Mutex::new(None),
            held: true,
        }
    }

    /// Whether it could not start (`held`).
    pub(crate) fn is_held(&self) -> bool {
        self.held
    }

    /// The revocation `r` was just written, with its audit record: store and queue its
    /// `lease.revoked` notice. Writes one outbox row; never waits on the receiver. A
    /// revocation that changed nothing is not one to tell (`r.revoked` is 0): nothing is sent.
    pub fn revoked(&self, r: &LeaseRevocation) {
        if r.revoked == 0 {
            return;
        }
        self.emit
            .emit(Notice::lease_revoked_in(self.emit.owner.tenant.as_ref(), r));
    }

    /// Queue depth, lag and failures of delivery, which `/readyz` reports. Degraded when it
    /// could not start (`held`).
    pub fn status(&self) -> SinkStatus {
        let s = self.queue.status();
        if self.held {
            held_status(s)
        } else {
            s
        }
    }

    /// Stop at once, waiting for nothing (a tenant served no more, or whose section
    /// changed): what is queued stays open in the outbox, and is delivered by the next
    /// notifier of the tenant that runs. The threads end on their own.
    pub fn stop_now(&self) {
        self.watch.stop();
        self.queue.stop_now();
    }

    /// Stop pruning, then deliver what is queued until `grace` has passed. Blocks.
    pub fn shutdown(&self, grace: Duration) {
        self.shutdown_by(crate::sink::instant_after(Instant::now(), grace));
    }

    /// [`shutdown`](Self::shutdown) by `until`, returning by then: a thread still busy then
    /// (a request in flight) is left to end on its own.
    pub(crate) fn shutdown_by(&self, until: Instant) {
        self.stop_by(until);
        if let Some(t) = self.pruner.lock().ok().and_then(|mut t| t.take()) {
            crate::sink::join_by(t, until);
        }
        self.queue.shutdown_by(until);
    }

    /// Begin a stop that delivers what is queued until `until`, without waiting.
    pub(crate) fn stop_by(&self, until: Instant) {
        self.watch.stop();
        self.queue.stop_at(until);
    }
}

impl Drop for LeaseNotifier {
    fn drop(&mut self) {
        self.watch.stop();
    }
}

/// Whether a restart left outbox rows of `stream` open, for [`OutboxSettle`] to hand to the
/// queue a batch at a time (SR-93), with new notices waiting behind them ([`Backlog`]). Read
/// before the queue starts, so before any new notice is stored. A read that fails is logged
/// and the backlog is drained anyway: the delivery thread reads the rows, if any.
fn backlog_at_start(stream: NoticeStream, store: &dyn NoticeOutbox) -> Backlog {
    let draining = match store.outbox_last_open_id_of(stream.kind_prefix()) {
        Ok(last) => last.is_some(),
        Err(e) => {
            // Not known: drain, so that the rows are read in their turn (a read that finds
            // none ends it at once).
            tracing::warn!(error = %e, "{} could not read the outbox at start: reading it from the delivery thread", stream.section());
            true
        }
    };
    Backlog {
        draining: AtomicBool::new(draining),
        ..Backlog::default()
    }
}

/// Count the outbox rows of the notifier a restart left open (the delivery thread reads them
/// in batches, [`OutboxSettle`]). An error is logged: the notifier starts anyway.
fn count_open(emit: &Emitter) {
    let section = emit.stream.section();
    match emit.store.outbox_open_count_of(emit.stream.kind_prefix()) {
        Ok(n) => {
            emit.counters().outbox_rows(n);
            if n > 0 {
                tracing::info!(
                    notices = n,
                    "{section} delivering notices stored before the restart"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "{section} could not count the outbox"),
    }
}

/// What a restart left besides the open outbox rows: watch every approval still pending whose
/// expiry is within `retention` (the watcher queues `approval.expired` at once for one that
/// expired while the server was down). Errors are logged: the notifier starts anyway.
fn watch_pending(emit: &Emitter, watch: &Watch, retention: Duration) {
    let oldest = utc_before(emit.clock.now_utc(), retention);
    match emit.store.pending_approvals(MAX_WATCHED) {
        Ok(pending) => {
            for a in pending.iter().filter(|a| a.expires_at > oldest) {
                watch.add(&a.id, watch.due_at(a.expires_at));
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "[approvals.notify] could not read the pending approvals: those waiting before the restart get no approval.expired notice")
        }
    }
}

/// Delete this notifier's outbox rows settled longer than `retention` ago.
fn prune_outbox(emit: &Emitter, retention: Duration) {
    let section = emit.stream.section();
    match emit.store.outbox_prune_of(
        emit.stream.kind_prefix(),
        utc_before(emit.clock.now_utc(), retention),
    ) {
        Ok(0) => {}
        Ok(n) => tracing::debug!(rows = n, "{section} pruned the outbox"),
        Err(e) => tracing::warn!(error = %e, "{section} pruning the outbox failed"),
    }
}

/// How often a gated notifier's background loop looks again at the node's term.
const WORKER_POLL: Duration = Duration::from_millis(250);

/// A notifier's background loop: prune its outbox every [`OUTBOX_PRUNE_PERIOD`] (and once at
/// start), and hand each id of `watch` that comes due to `on_due`, until stopped.
///
/// With a `gate` (ADR-0037 section 2; plan PR 7b-2b) it does nothing while the node does not
/// serve; each step runs under the scope of the term it began in; at each new term it runs
/// `on_term` first (the approval notifier forgets what it watched and reads the pending
/// approvals again) and prunes; and an id that comes due once its term is over is left to
/// the next term, which reads it again from the store.
fn maintain(
    watch: &Watch,
    emit: &Emitter,
    retention: Duration,
    gate: Option<&crate::cluster::Workers>,
    on_term: impl Fn(&Watch, &Emitter),
    on_due: impl Fn(&Watch, &Emitter, String),
) {
    use crate::cluster::Scope;
    let clock = &emit.clock;
    let mut prune_at = clock.now();
    let mut term = None;
    loop {
        let scope = match gate {
            None => None,
            Some(g) => match g.scope() {
                Some(s) => Some(s),
                None => {
                    if watch.idle(WORKER_POLL) {
                        return;
                    }
                    continue;
                }
            },
        };
        let now_term = crate::cluster::term_of(scope);
        Scope::run(scope, || {
            if gate.is_some() && now_term != term {
                term = now_term;
                on_term(watch, emit);
                prune_at = clock.now();
            }
            if clock.now() >= prune_at {
                prune_outbox(emit, retention);
                prune_at = clock.now() + OUTBOX_PRUNE_PERIOD;
            }
        });
        let until = match gate {
            Some(_) => prune_at.min(clock.now() + WORKER_POLL),
            None => prune_at,
        };
        match watch.next_due(until) {
            Next::Due(id) => {
                if let (Some(g), Some(t)) = (gate, now_term) {
                    if !g.still(t) {
                        // The next term reads the pending approvals again.
                        continue;
                    }
                }
                Scope::run(scope, || on_due(watch, emit, id));
            }
            Next::Timeout => {}
            Next::Stop => return,
        }
    }
}

/// The expiry watcher's step for a due approval: queue `approval.expired` if it is still
/// pending once its expiry has passed.
fn expire_if_pending(watch: &Watch, emit: &Emitter, id: String) {
    let leases: &dyn ApprovalStore = emit.store.as_ref();
    let clock = &emit.clock;
    match leases.approval(&id) {
        Ok(Some(a)) if a.state == ApprovalState::Pending => {
            if a.is_expired(clock.now_utc()) {
                emit.emit(emit.notice(NoticeKind::Expired, &a));
            } else {
                // The clocks disagree by a little: look again.
                watch.add(
                    &a.id,
                    watch.due_at(a.expires_at).max(clock.now() + EXPIRY_GRACE),
                );
            }
        }
        // Decided, used, or gone (pruned, or dropped after a failed audit append).
        Ok(_) => {}
        Err(e) => {
            emit.counters().dropped();
            tracing::warn!(approval = %id, error = %e, "[approvals.notify] approval unreadable at its expiry: no approval.expired notice");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_audit::{
        ApprovalLabel, ApprovalMethod, Approver, LeaseTree, NoticeOutbox, SqliteLeaseStore,
    };
    use attenuo_core::{
        AgentId, Capability, DelegationChain, Hop, LeaseId, OriginatingUser, UntrustedArg,
    };

    fn approval(state: ApprovalState) -> Approval {
        let t = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let hop = |agent: &str, lease: &str| Hop {
            agent: AgentId::new(agent),
            capabilities: std::iter::once(Capability::new("github", "*")).collect(),
            lease: LeaseId::new(lease),
            expires_at: t + time::Duration::hours(1),
            issued_at: t,
        };
        let chain = DelegationChain {
            originating_user: OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: t,
                attributes: Default::default(),
            },
            hops: vec![hop("planner", "l0"), hop("coder", "l1")],
        };
        Approval {
            id: "11111111-1111-4111-8111-111111111111".into(),
            chain_id: LeaseId::new("l0"),
            lease: LeaseId::new("l1"),
            call_hash: "ab".repeat(32),
            server: "github".into(),
            tool: "delete_repo".into(),
            arguments: json!({"repo": "alice/site", "token": "ghp_secret"}),
            labels: vec![
                ApprovalLabel {
                    source: "github/read_web".into(),
                    seq: 3,
                },
                ApprovalLabel {
                    source: "github/read_web".into(),
                    seq: 4,
                },
            ],
            untrusted_args: Vec::new(),
            untrusted_args_left_out: 0,
            index_incomplete: false,
            decision_id: "22222222-2222-4222-8222-222222222222".into(),
            chain,
            created_at: t,
            expires_at: t + time::Duration::seconds(120),
            state,
            approver: None,
            decided_at: None,
            consumed_by: None,
            jkt: None,
            x5t_s256: None,
        }
    }

    #[test]
    fn pending_notice_has_the_fields_and_no_arguments() {
        let a = approval(ApprovalState::Pending);
        let v = notice_json(NoticeKind::Pending, "e1", &a);
        assert_eq!(
            v,
            json!({
                "type": "approval.pending",
                "event_id": "e1",
                "approval_id": a.id,
                "decision_id": a.decision_id,
                "chain_id": "l0",
                "server": "github",
                "tool": "delete_repo",
                "call_hash": a.call_hash,
                "subject": "alice",
                "issuer": "https://idp.example",
                "agent": "coder",
                "chain_depth": 2,
                "requested_at": "2026-05-28T20:26:40Z",
                "expires_at": "2026-05-28T20:28:40Z",
                "reason": "a policy asks for approval of this call; the run read untrusted \
                           results from github/read_web",
                "binding": {"kind": "none"},
            })
        );
        // The holder a request must prove to consume it (ADR-0027).
        let mut bound = a.clone();
        bound.x5t_s256 = Some("C1".into());
        assert_eq!(
            notice_json(NoticeKind::Pending, "e1", &bound)["binding"],
            json!({"kind": "certificate", "thumbprint": "C1"})
        );
        let body = String::from_utf8(Notice::new(NoticeKind::Pending, &a).body).unwrap();
        assert!(
            !body.contains("alice/site") && !body.contains("ghp_secret"),
            "{body}"
        );
        assert!(!body.contains("arguments"), "{body}");
    }

    #[test]
    fn decided_notice_names_the_decision_and_the_approver() {
        let mut a = approval(ApprovalState::Declined);
        a.approver = Some(Approver {
            subject: "urn:attenuo:admin".into(),
            method: ApprovalMethod::AdminToken,
        });
        a.decided_at = Some(a.created_at + time::Duration::seconds(5));
        let v = notice_json(NoticeKind::Decided, "e2", &a);
        assert_eq!(v["type"], "approval.decided");
        assert_eq!(v["decision"], "decline");
        assert_eq!(
            v["decided_by"],
            json!({"subject": "urn:attenuo:admin", "by": "operator"})
        );
        assert_eq!(v["decided_at"], "2026-05-28T20:26:45Z");
        a.state = ApprovalState::Granted;
        assert_eq!(
            notice_json(NoticeKind::Decided, "e3", &a)["decision"],
            "grant"
        );
        // Expired and pending notices carry no decision.
        let e = notice_json(NoticeKind::Expired, "e4", &a);
        assert_eq!(e["type"], "approval.expired");
        assert!(e.get("decision").is_none() && e.get("decided_by").is_none());
    }

    #[test]
    fn reason_says_which_arguments_could_not_be_checked() {
        let arg = |arg: &str, seq, kind| UntrustedArg {
            arg: arg.into(),
            seq,
            kind,
        };
        let mut a = approval(ApprovalState::Pending);
        a.labels.clear();
        a.untrusted_args = vec![arg("body", None, UntrustedKind::Unreadable)];
        assert_eq!(
            reason_summary(&a),
            "a policy asks for approval of this call; 1 argument could not be checked and counts \
             as untrusted"
        );
        a.untrusted_args
            .push(arg("to", Some(3), UntrustedKind::Entity));
        a.untrusted_args
            .push(arg("to", Some(5), UntrustedKind::Leaf));
        a.untrusted_args
            .push(arg("z", None, UntrustedKind::Unreadable));
        assert_eq!(
            reason_summary(&a),
            "a policy asks for approval of this call; 1 argument matches an untrusted result; \
             2 arguments could not be checked and count as untrusted"
        );
    }

    #[test]
    fn reason_says_what_is_not_named() {
        let asks = "a policy asks for approval of this call";
        let mut a = approval(ApprovalState::Pending);
        a.labels.clear();
        a.untrusted_args_left_out = 1;
        assert_eq!(
            reason_summary(&a),
            format!("{asks}; 1 more argument counts as untrusted and is not named here")
        );
        a.untrusted_args_left_out = 12;
        a.index_incomplete = true;
        assert_eq!(
            reason_summary(&a),
            format!(
                "{asks}; 12 more arguments count as untrusted and are not named here; the server \
                 did not check all that this run has read, so an argument may carry untrusted \
                 text that is not named here"
            )
        );
    }

    #[test]
    fn reason_lists_at_most_three_sources_and_counts_matched_arguments() {
        let mut a = approval(ApprovalState::Pending);
        a.labels.clear();
        assert_eq!(
            reason_summary(&a),
            "a policy asks for approval of this call"
        );
        a.labels = ["a/x", "b/y", "c/z", "d/w", "e/v"]
            .iter()
            .enumerate()
            .map(|(i, s)| ApprovalLabel {
                source: (*s).into(),
                seq: i as u64,
            })
            .collect();
        assert_eq!(
            reason_summary(&a),
            "a policy asks for approval of this call; the run read untrusted results from \
             a/x, b/y, c/z and 2 more"
        );
    }

    /// RFC 4231 test case 2, then the header built on it.
    #[test]
    fn signature_is_hmac_sha256_over_timestamp_dot_body() {
        assert_eq!(
            hmac_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let body = br#"{"type":"approval.pending"}"#;
        let sig = signature(b"Jefe", 1_780_000_000, body);
        let mut msg = b"1780000000.".to_vec();
        msg.extend_from_slice(body);
        assert_eq!(sig, format!("t=1780000000,v1={}", hmac_hex(b"Jefe", &msg)));
        assert_ne!(
            sig,
            signature(b"Jefe", 1_780_000_001, body),
            "the time is signed"
        );
        assert_ne!(sig, signature(b"other", 1_780_000_000, body));
    }

    #[test]
    fn event_id_is_a_stable_uuid_per_approval_and_type() {
        let a = event_id_for(NoticeKind::Pending, "a1");
        assert_eq!(a, event_id_for(NoticeKind::Pending, "a1"));
        assert_ne!(a, event_id_for(NoticeKind::Expired, "a1"));
        assert_ne!(a, event_id_for(NoticeKind::Pending, "a2"));
        let u = uuid::Uuid::parse_str(&a).unwrap();
        assert_eq!(u.get_version_num(), 8);
        assert_eq!(u.get_variant(), uuid::Variant::RFC4122);
        let n = Notice::new(NoticeKind::Pending, &approval(ApprovalState::Pending));
        let body: Value = serde_json::from_slice(&n.body).unwrap();
        assert_eq!(body["event_id"], n.event_id);
        for k in [
            NoticeKind::Pending,
            NoticeKind::Decided,
            NoticeKind::Expired,
        ] {
            assert_eq!(NoticeKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(NoticeKind::parse("approval.other"), None);
    }

    #[test]
    fn webhook_debug_shows_the_host_only() {
        let w = WebhookNotify::new(
            "https://hooks.example/p/very-secret-path?key=k",
            &[("authorization".into(), "Bearer s3cret".into())],
            b"x".repeat(32),
            Duration::from_secs(1),
        )
        .unwrap();
        let d = format!("{w:?}");
        assert!(d.contains("hooks.example"), "{d}");
        assert!(!d.contains("very-secret") && !d.contains("s3cret") && !d.contains("key=k"));
    }

    #[test]
    fn config_validation() {
        let mut c = NotifySection::new("https://hooks.example/attenuo");
        c.validate().unwrap();
        for bad in [
            "ftp://hooks.example/",
            "https://user:pw@hooks.example/",
            "https://hooks.example/#x",
            "not a url",
        ] {
            c.url = bad.into();
            assert!(c.validate().is_err(), "{bad}");
        }
        c.url = "https://hooks.example/".into();
        c.headers.insert("X-Attenuo-Signature".into(), "E".into());
        assert!(c.validate().is_err());
        c.headers.clear();
        c.headers.insert("content-type".into(), "E".into());
        assert!(c.validate().is_err());
        c.headers.clear();
        c.headers.insert("authorization".into(), String::new());
        assert!(c.validate().is_err());
        c.headers.clear();
        c.max_attempts = 0;
        assert!(c.validate().is_err());
    }

    /// SR-96: the plain-http warning reads the scheme as the URL parser does, so an upper-case
    /// `HTTP://` to another host is warned about too, and every loopback address is exempt.
    #[test]
    fn plain_http_to_another_host_is_detected_in_any_case_sr96() {
        for url in [
            "http://hooks.example/a",
            "HTTP://hooks.example/a",
            "Http://10.0.0.5:8080/",
            "http://[2001:db8::1]/",
        ] {
            assert!(plain_http_off_loopback(url), "{url}");
        }
        for url in [
            "https://hooks.example/a",
            "HTTPS://hooks.example/a",
            "http://localhost:9000/",
            "http://LOCALHOST/",
            "http://127.0.0.1/",
            "http://127.0.0.2:9/",
            "http://[::1]:9/",
        ] {
            assert!(!plain_http_off_loopback(url), "{url}");
        }
    }

    /// Records the event ids it delivers. While `hold` is set, the first delivery tells
    /// `started` and waits for `release`.
    #[derive(Default)]
    struct Recorder {
        got: Mutex<Vec<String>>,
        hold: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    struct RecorderRef(Arc<Recorder>);

    #[async_trait]
    impl Deliver<Notice> for RecorderRef {
        async fn deliver(&self, n: &Notice) -> Result<(), String> {
            let hold = self.0.hold.lock().unwrap().take();
            if let Some((started, release)) = hold {
                started.send(()).unwrap();
                release.recv().unwrap();
            }
            self.0.got.lock().unwrap().push(n.event_id.clone());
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

    /// A store with `n` open outbox rows, as a restart finds them: their event ids, in order.
    fn store_with_open_rows(n: usize) -> (Arc<SqliteLeaseStore>, Vec<String>) {
        let store = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
        let now = OffsetDateTime::now_utc();
        let mut events = Vec::new();
        for i in 0..n {
            let mut a = approval(ApprovalState::Pending);
            a.id = format!("00000000-0000-4000-8000-{i:012}");
            let notice = Notice::new(NoticeKind::Pending, &a);
            let new = NewNotice {
                event_id: &notice.event_id,
                kind: notice.kind.as_str(),
                approval_id: &notice.about,
                body: &notice.body,
            };
            store.outbox_insert(new, now).unwrap().unwrap();
            events.push(notice.event_id);
        }
        // One already delivered before the restart: not sent again.
        let done = event_id_for(NoticeKind::Decided, "delivered-before");
        let row = store
            .outbox_insert(
                NewNotice {
                    event_id: &done,
                    kind: "approval.decided",
                    approval_id: "delivered-before",
                    body: b"{}",
                },
                now,
            )
            .unwrap()
            .unwrap();
        store.outbox_delivered(row, now).unwrap();
        (store, events)
    }

    fn start(
        store: &Arc<SqliteLeaseStore>,
        recorder: &Arc<Recorder>,
        capacity: usize,
    ) -> (ApprovalNotifier, Arc<Metrics>) {
        let metrics = Metrics::new();
        let limits = SinkLimits {
            capacity,
            max_lag: Duration::from_secs(3600),
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        };
        let n = ApprovalNotifier::with_deliver(
            Box::new(RecorderRef(recorder.clone())),
            limits,
            3,
            Duration::from_secs(3600),
            metrics.clone(),
            store.clone(),
            attenuo_core::clock::system_clock(),
            None,
        )
        .unwrap();
        (n, metrics)
    }

    /// SR-93: after a restart with more open rows than the queue holds, every row gets a
    /// delivery attempt, in order, and none is given up for lack of room.
    #[test]
    fn a_backlog_longer_than_the_queue_is_delivered_whole_and_in_order_sr93() {
        let (store, events) = store_with_open_rows(23);
        let recorder = Arc::new(Recorder::default());
        let (n, metrics) = start(&store, &recorder, 4);
        wait_until(|| recorder.got.lock().unwrap().len() >= events.len());
        n.shutdown(Duration::from_secs(5));
        assert_eq!(*recorder.got.lock().unwrap(), events);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
        let text = metrics.render();
        assert!(
            text.contains("attenuo_approval_notify_dropped_total 0\n"),
            "{text}"
        );
        assert!(
            text.contains("attenuo_approval_notify_delivered_total 23\n"),
            "{text}"
        );
    }

    /// An outbox that refuses its first `fail_reads` backlog reads and its first
    /// `fail_settles` settle writes with `Overloaded`, as a busy shared job connection does.
    #[derive(Debug)]
    struct BusyOutbox {
        inner: Arc<SqliteLeaseStore>,
        fail_reads: std::sync::atomic::AtomicU32,
        fail_settles: std::sync::atomic::AtomicU32,
        fail_last: std::sync::atomic::AtomicU32,
        /// Backlog reads asked for so far, refused or not.
        reads: std::sync::atomic::AtomicU32,
        /// When each backlog read was asked for, and the term it ran under (`None`: none).
        read_at: Mutex<Vec<(Instant, Option<crate::cluster::Scope>)>>,
        /// When set, the next backlog read, once done, says so and waits to be let go.
        hold_read: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl BusyOutbox {
        fn refuse(n: &std::sync::atomic::AtomicU32) -> Result<(), AuditError> {
            let left = n.load(Ordering::Acquire);
            if left > 0 {
                n.store(left - 1, Ordering::Release);
                return Err(AuditError::Overloaded("busy for this test"));
            }
            Ok(())
        }
    }

    impl NoticeOutbox for BusyOutbox {
        fn outbox_insert(
            &self,
            n: NewNotice<'_>,
            now: OffsetDateTime,
        ) -> Result<Option<i64>, AuditError> {
            self.inner.outbox_insert(n, now)
        }
        fn outbox_open_between_of(
            &self,
            prefix: &str,
            after: i64,
            through: i64,
            limit: usize,
        ) -> Result<Vec<OutboxNotice>, AuditError> {
            self.read_at
                .lock()
                .unwrap()
                .push((Instant::now(), crate::cluster::Scope::current()));
            self.reads.fetch_add(1, Ordering::AcqRel);
            Self::refuse(&self.fail_reads)?;
            let rows = self
                .inner
                .outbox_open_between_of(prefix, after, through, limit);
            let hold = self.hold_read.lock().unwrap().take();
            if let Some((done, release)) = hold {
                done.send(()).unwrap();
                release.recv().unwrap();
            }
            rows
        }
        fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError> {
            Self::refuse(&self.fail_last)?;
            self.inner.outbox_last_open_id_of(prefix)
        }
        fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError> {
            self.inner.outbox_open_count_of(prefix)
        }
        fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError> {
            Self::refuse(&self.fail_settles)?;
            self.inner.outbox_delivered(id, now)
        }
        fn outbox_given_up(
            &self,
            id: i64,
            attempts: u32,
            now: OffsetDateTime,
        ) -> Result<bool, AuditError> {
            Self::refuse(&self.fail_settles)?;
            self.inner.outbox_given_up(id, attempts, now)
        }
        fn outbox_retry(
            &self,
            id: i64,
            attempts: u32,
            next: OffsetDateTime,
        ) -> Result<(), AuditError> {
            Self::refuse(&self.fail_settles)?;
            self.inner.outbox_retry(id, attempts, next)
        }
        fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError> {
            self.inner.outbox_prune_of(prefix, before)
        }
    }

    fn busy_settle(
        store: &Arc<SqliteLeaseStore>,
        fail_reads: u32,
        fail_settles: u32,
    ) -> (OutboxSettle, Arc<BusyOutbox>) {
        let busy = Arc::new(BusyOutbox {
            inner: store.clone(),
            fail_reads: fail_reads.into(),
            fail_settles: fail_settles.into(),
            fail_last: 0.into(),
            reads: 0.into(),
            read_at: Mutex::new(Vec::new()),
            hold_read: Mutex::new(None),
        });
        let settle = OutboxSettle {
            stream: NoticeStream::Approvals,
            store: busy.clone(),
            metrics: Metrics::new(),
            own: None,
            backlog: Arc::new(backlog_at_start(NoticeStream::Approvals, &**store)),
            clock: attenuo_core::clock::system_clock(),
            sweep_every: OUTBOX_SWEEP_EVERY,
        };
        (settle, busy)
    }

    /// A backlog read the store refuses for now (a busy shared connection) does not end the
    /// drain: the delivery thread reads again after a wait, with nothing pushed meanwhile,
    /// and every row is delivered in order.
    #[test]
    fn a_backlog_read_refused_for_now_is_read_again_and_the_drain_goes_on() {
        let (store, events) = store_with_open_rows(6);
        let (settle, busy) = busy_settle(&store, 3, 0);
        let recorder = Arc::new(Recorder::default());
        let limits = SinkLimits {
            capacity: 4,
            max_lag: Duration::from_secs(3600),
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        };
        let queue = Queue::start_owned(
            Box::new(RecorderRef(recorder.clone())),
            limits,
            NoticeStream::Approvals.role(3),
            Metrics::new(),
            Some(Box::new(settle)),
            QueueOwner::default(),
        )
        .unwrap();
        wait_until(|| recorder.got.lock().unwrap().len() >= events.len());
        queue.shutdown(Duration::from_secs(5));
        assert_eq!(busy.fail_reads.load(Ordering::Acquire), 0);
        assert_eq!(*recorder.got.lock().unwrap(), events);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
    }

    /// So is a read of sealed notices while the tenant's keys cannot be had. A notice that
    /// does not open at all is no passing fault: it ends the drain.
    #[test]
    fn a_backlog_read_without_the_tenants_keys_is_read_again() {
        use attenuo_audit::value_seal::testing::{unavailable, TestSealing};
        let sealing = Arc::new(TestSealing::default());
        let store = Arc::new(
            SqliteLeaseStore::open_in_memory()
                .unwrap()
                .with_value_sealing(sealing.clone()),
        );
        let body = br#"{"event":"approval.pending"}"#;
        store
            .outbox_insert(
                NewNotice {
                    event_id: "e1",
                    kind: "approval.pending",
                    approval_id: "a1",
                    body,
                },
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        let (settle, _busy) = busy_settle(&store, 0, 0);
        sealing.on_call(|_, _| Err(unavailable("the key service does not answer")));
        assert!(settle.next_backlog(4).is_empty());
        assert!(settle.backlog.is_draining());
        sealing.no_hook();
        let found = settle.next_backlog(4);
        assert_eq!(found.len(), 1);
        assert_eq!(&found[0].body[..], body);

        let (settle, _busy) = busy_settle(&store, 0, 0);
        store
            .with_connection(|c| {
                c.execute("UPDATE notice_outbox SET event_id = 'e2'", [])?;
                Ok(())
            })
            .unwrap();
        assert!(settle.next_backlog(4).is_empty());
        assert!(!settle.backlog.is_draining());
    }

    /// A read refused for now keeps the drain; past the cap of tries in a row, it ends it.
    #[test]
    fn a_backlog_refused_read_past_the_cap_of_tries_ends_the_drain() {
        let (store, _) = store_with_open_rows(2);
        let (settle, _busy) = busy_settle(&store, 2, 0);
        assert!(settle.next_backlog(4).is_empty());
        assert!(settle.backlog.is_draining());
        assert_eq!(settle.refill_again(), Some(BACKLOG_RETRY_FIRST));
        settle
            .backlog
            .failed_reads
            .store(BACKLOG_RETRY_TRIES, Ordering::Release);
        assert!(settle.next_backlog(4).is_empty());
        assert!(!settle.backlog.is_draining());
        // The rows left are read again by the next sweep, not before.
        let wait = settle.refill_again().expect("a sweep is due later");
        assert!(wait > OUTBOX_SWEEP_EVERY / 2 && wait <= OUTBOX_SWEEP_EVERY * 2);
    }

    /// A read at start that fails does not skip the backlog: the delivery thread drains it,
    /// and a read that finds no row ends the drain at once.
    #[test]
    fn a_failed_read_at_start_leaves_the_backlog_to_the_delivery_thread() {
        let (store, _) = store_with_open_rows(1);
        let (_, busy) = busy_settle(&store, 0, 0);
        busy.fail_last.store(1, Ordering::Release);
        assert!(backlog_at_start(NoticeStream::Approvals, &*busy).is_draining());
        assert!(!backlog_at_start(NoticeStream::Leases, &*busy).is_draining());
    }

    /// The wait before the backlog is read again doubles, and is capped.
    #[test]
    fn the_backlog_read_again_waits_longer_each_time_up_to_a_cap() {
        assert_eq!(backlog_retry_wait(1), BACKLOG_RETRY_FIRST);
        assert_eq!(backlog_retry_wait(2), BACKLOG_RETRY_FIRST * 2);
        assert_eq!(backlog_retry_wait(40), BACKLOG_RETRY_MAX);
        assert_eq!(backlog_retry_wait(u32::MAX), BACKLOG_RETRY_MAX);
    }

    /// A settle write the store refuses for now is written again, so a delivered notice's row
    /// is closed and not delivered a second time after a restart. A drop is told on the
    /// pushing thread, which does not wait: its row stays open.
    #[test]
    fn a_settle_refused_for_now_is_written_again() {
        let (store, _) = store_with_open_rows(2);
        let rows = store.outbox_open_between(0, i64::MAX, 10).unwrap();
        let notices: Vec<Notice> = rows.into_iter().filter_map(Notice::from_outbox).collect();
        let (settle, busy) = busy_settle(&store, 0, 2);
        settle.settled(&notices[0], Settled::Delivered);
        assert_eq!(busy.fail_settles.load(Ordering::Acquire), 0);
        assert_eq!(store.outbox_open_count().unwrap(), 1);
        busy.fail_settles.store(1, Ordering::Release);
        settle.settled(&notices[1], Settled::Dropped);
        assert_eq!(store.outbox_open_count().unwrap(), 1);
    }

    /// SR-93: a notice stored while the backlog drains is delivered once, read from the outbox
    /// behind the rows stored before it, and so is a row stored there by any other path then
    /// (a bare insert here). Once the delivery thread has caught up, a notice is queued when it
    /// is stored and the outbox is not read again: a row that is stored but never queued (an
    /// `emit` cut off between its insert and its push, stood in for by a bare insert) stays
    /// open for the next restart instead of being delivered twice.
    #[test]
    fn a_notice_stored_while_the_backlog_drains_is_delivered_once_sr93() {
        let (store, events) = store_with_open_rows(10);
        let recorder = Arc::new(Recorder::default());
        let (started, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release) = std::sync::mpsc::channel();
        *recorder.hold.lock().unwrap() = Some((started, release));
        let (n, metrics) = start(&store, &recorder, 4);
        // The first backlog row is in flight, the other one of its batch is queued.
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(n.draining());
        let mut fresh = approval(ApprovalState::Pending);
        fresh.id = "33333333-3333-4333-8333-333333333333".into();
        fresh.expires_at = OffsetDateTime::now_utc() + time::Duration::hours(1);
        n.handle().pending(&fresh);
        // Stored, not queued: only the rest of the first batch is in the queue.
        assert_eq!(n.status().queued, 1);
        let fresh_event = event_id_for(NoticeKind::Pending, &fresh.id);
        let insert = |event: &str, kind: &str| {
            store
                .outbox_insert(
                    NewNotice {
                        event_id: event,
                        kind,
                        approval_id: &fresh.id,
                        body: b"{}",
                    },
                    OffsetDateTime::now_utc(),
                )
                .unwrap()
                .unwrap()
        };
        let mid_drain = event_id_for(NoticeKind::Expired, &fresh.id);
        insert(&mid_drain, "approval.expired");
        release_tx.send(()).unwrap();
        wait_until(|| !n.draining());
        // Caught up: queued as stored, and a bare insert is not read any more.
        let mut later = approval(ApprovalState::Pending);
        later.id = "55555555-5555-4555-8555-555555555555".into();
        later.expires_at = OffsetDateTime::now_utc() + time::Duration::hours(1);
        n.handle().pending(&later);
        let later_event = event_id_for(NoticeKind::Pending, &later.id);
        let never_pushed = event_id_for(NoticeKind::Decided, &fresh.id);
        insert(&never_pushed, "approval.decided");
        wait_until(|| recorder.got.lock().unwrap().len() > events.len() + 2);
        // Shutting down delivers anything still queued, so a second copy would show here.
        n.shutdown(Duration::from_secs(5));
        let got = recorder.got.lock().unwrap().clone();
        // The backlog in the order it was stored, the two notices stored during the drain
        // behind it, then the one queued once the drain was over.
        let mut want = events.clone();
        want.extend([fresh_event, mid_drain, later_event]);
        assert_eq!(got, want);
        // Only the row whose push never came is open: the outbox was not read again.
        assert!(store.outbox_open_id(&never_pushed).unwrap().is_some());
        assert_eq!(store.outbox_open_count().unwrap(), 1);
        assert!(metrics
            .render()
            .contains("attenuo_approval_notify_dropped_total 0\n"));
    }

    /// The notices of one approval go out in the order they were stored across a restart: an
    /// `approval.expired` (or `approval.decided`) stored while that approval's
    /// `approval.pending` is still unread in the outbox goes out after it, not before. Before
    /// the fix the new notice was queued at once and could overtake the backlog, which a
    /// receiver saw as an expiry of an approval it had never heard of.
    #[test]
    fn a_notice_stored_during_the_drain_never_overtakes_its_approvals_pending_one() {
        let (store, events) = store_with_open_rows(10);
        let recorder = Arc::new(Recorder::default());
        let (started, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release) = std::sync::mpsc::channel();
        *recorder.hold.lock().unwrap() = Some((started, release));
        let (n, metrics) = start(&store, &recorder, 4);
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // Rows 1 and 2 are in the first batch; row 6's approval is still unread. It expires,
        // and another is decided.
        let mut expired = approval(ApprovalState::Pending);
        expired.id = "00000000-0000-4000-8000-000000000006".into();
        let mut decided = approval(ApprovalState::Granted);
        decided.id = "00000000-0000-4000-8000-000000000008".into();
        n.emit.emit(Notice::new(NoticeKind::Expired, &expired));
        n.handle().decided(&decided);
        release_tx.send(()).unwrap();
        wait_until(|| recorder.got.lock().unwrap().len() >= events.len() + 2);
        n.shutdown(Duration::from_secs(5));
        let got = recorder.got.lock().unwrap().clone();
        let mut want = events.clone();
        want.push(event_id_for(NoticeKind::Expired, &expired.id));
        want.push(event_id_for(NoticeKind::Decided, &decided.id));
        assert_eq!(got, want);
        let pos = |e: &str| got.iter().position(|g| g == e).unwrap();
        assert!(pos(&events[6]) < pos(&want[events.len()]));
        assert!(pos(&events[8]) < pos(&want[events.len() + 1]));
        assert_eq!(store.outbox_open_count().unwrap(), 0);
        assert!(metrics
            .render()
            .contains("attenuo_approval_notify_dropped_total 0\n"));
    }

    /// SR-98: a backlog batch leaves room in the queue, and nothing that arrives while it is
    /// delivered pushes any of it out: with the batch as large as the queue, the second new
    /// notice dropped a backlog row (given up without one attempt), and the queue read as full
    /// on `/readyz` for the whole backlog. New notices now wait in the outbox behind the
    /// backlog, so they take no room in the queue while it drains.
    #[test]
    fn notices_queued_while_a_backlog_batch_drains_drop_none_of_it_sr98() {
        let (store, events) = store_with_open_rows(10);
        let recorder = Arc::new(Recorder::default());
        let (started, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release) = std::sync::mpsc::channel();
        *recorder.hold.lock().unwrap() = Some((started, release));
        let (n, metrics) = start(&store, &recorder, 4);
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // The first backlog row is in flight and the rest of its batch is queued.
        let st = n.status();
        assert!(st.queued < st.capacity, "{st:?}");
        assert!(!st.degraded, "{st:?}");
        let mut fresh_events = Vec::new();
        for i in 0..2 {
            let mut fresh = approval(ApprovalState::Pending);
            fresh.id = format!("44444444-4444-4444-8444-{i:012}");
            fresh.expires_at = OffsetDateTime::now_utc() + time::Duration::hours(1);
            n.handle().pending(&fresh);
            fresh_events.push(event_id_for(NoticeKind::Pending, &fresh.id));
        }
        let st = n.status();
        assert!(st.queued < st.capacity, "{st:?}");
        release_tx.send(()).unwrap();
        // Every row is closed once it is delivered, or given up when a full queue drops it.
        wait_until(|| store.outbox_open_count().unwrap() == 0);
        n.shutdown(Duration::from_secs(5));
        let got = recorder.got.lock().unwrap().clone();
        // The backlog, then the new notices, in the order they were stored.
        let mut want = events.clone();
        want.extend(fresh_events);
        assert_eq!(got, want);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
        assert!(metrics
            .render()
            .contains("attenuo_approval_notify_dropped_total 0\n"));
    }

    /// A gated notifier (plan PR 7b-2b): it reads and sends nothing before the node serves;
    /// each term it serves begins by reading every open outbox row again, so a row stored
    /// while it did not serve (by another leader, say) is delivered by the next term, and a
    /// row delivered before is not sent again.
    #[test]
    fn a_gated_notifier_reads_the_outbox_again_at_each_term() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (store, mut events) = store_with_open_rows(3);
        let recorder = Arc::new(Recorder::default());
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        let limits = SinkLimits {
            capacity: 4,
            max_lag: Duration::from_secs(3600),
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        };
        let n = ApprovalNotifier::with_deliver(
            Box::new(RecorderRef(recorder.clone())),
            limits,
            3,
            Duration::from_secs(3600),
            Metrics::new(),
            store.clone(),
            attenuo_core::clock::system_clock(),
            Some(crate::cluster::Workers::of(&l)),
        )
        .unwrap();
        // The takeover has not run: the node does not serve, nothing is read or sent. The
        // first term then delivers every open row.
        assert!(recorder.got.lock().unwrap().is_empty());
        rt.block_on(l.ensure_ready());
        wait_until(|| recorder.got.lock().unwrap().len() >= events.len());
        assert_eq!(*recorder.got.lock().unwrap(), events);
        // The node loses the lead; meanwhile a row is stored by another path.
        l.set_serving(None);
        let mut a = approval(ApprovalState::Pending);
        a.id = "00000000-0000-4000-8000-999999999999".into();
        let notice = Notice::new(NoticeKind::Pending, &a);
        store
            .outbox_insert(
                NewNotice {
                    event_id: &notice.event_id,
                    kind: notice.kind.as_str(),
                    approval_id: &notice.about,
                    body: &notice.body,
                },
                OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();
        events.push(notice.event_id);
        // The next term reads the outbox again: the new row only.
        l.set_serving(Some(1));
        rt.block_on(l.ensure_ready());
        wait_until(|| recorder.got.lock().unwrap().len() >= events.len());
        n.shutdown(Duration::from_secs(5));
        assert_eq!(*recorder.got.lock().unwrap(), events);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
    }

    #[test]
    fn watch_returns_ids_in_expiry_order_and_forgets_removed_ones() {
        let clock = attenuo_core::ManualClock::new();
        let w = Watch::new(clock.clone());
        let now = clock.now();
        assert!(w.add("b", now + Duration::from_secs(20)));
        assert!(w.add("a", now));
        assert!(w.add("c", now + Duration::from_secs(10)));
        w.remove("c");
        let later = now + Duration::from_secs(3600);
        assert_eq!(w.next_due(later), Next::Due("a".into()));
        // "b" is not due yet; step the clock to it instead of waiting.
        assert_eq!(w.next_due(clock.now()), Next::Timeout);
        clock.advance(Duration::from_secs(20));
        assert_eq!(w.next_due(later), Next::Due("b".into()));
        assert_eq!(w.next_due(clock.now()), Next::Timeout);
        w.stop();
        assert_eq!(w.next_due(later), Next::Stop);
    }

    fn revocation() -> LeaseRevocation {
        LeaseRevocation {
            lease_ids: vec![LeaseId::new("l1")],
            chain_ids: vec![LeaseId::new("l0")],
            truncated: false,
            selector: None,
            revoked: 3,
            reason: "revoked by alice".into(),
            revoked_at: OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap(),
            audit_record_id: Some(
                uuid::Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
            ),
            by: "alice".into(),
            by_subject: "urn:attenuo:admin:alice".into(),
            nonce: uuid::Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
        }
    }

    #[test]
    fn lease_notice_has_the_fields_and_nothing_else() {
        let r = revocation();
        assert_eq!(
            lease_notice_json("e1", &r),
            json!({
                "type": "lease.revoked",
                "event_id": "e1",
                "lease_ids": ["l1"],
                "chain_ids": ["l0"],
                "truncated": false,
                "selector": null,
                "revoked": 3,
                "reason": "revoked by alice",
                "revoked_at": "2026-05-28T20:26:40Z",
                "audit_record_id": "33333333-3333-4333-8333-333333333333",
                "by": "alice",
                "by_subject": "urn:attenuo:admin:alice",
            })
        );
        let mut sel = r.clone();
        sel.selector = Some(json!({"user": "bob"}));
        sel.audit_record_id = None;
        let v = lease_notice_json("e2", &sel);
        assert_eq!(v["selector"], json!({"user": "bob"}));
        assert_eq!(v["audit_record_id"], Value::Null);
        let n = Notice::lease_revoked(&r);
        assert_eq!(n.kind, NoticeKind::LeaseRevoked);
        assert_eq!(n.about, "l1");
        assert_eq!(n.log_id(), "lease.revoked l1");
        let body: Value = serde_json::from_slice(&n.body).unwrap();
        assert_eq!(body["event_id"], n.event_id);
    }

    #[test]
    fn lease_event_id_is_stable_per_revocation_and_apart_from_approval_ids() {
        let r = revocation();
        let id = Notice::lease_revoked(&r).event_id;
        assert_eq!(id, Notice::lease_revoked(&r).event_id, "stable");
        assert_eq!(
            id,
            event_id_for(
                NoticeKind::LeaseRevoked,
                "33333333-3333-4333-8333-333333333333"
            ),
            "derived from the audit record id"
        );
        let u = uuid::Uuid::parse_str(&id).unwrap();
        assert_eq!(u.get_version_num(), 8);
        // Another request, another record: another id. Same key, approval type: another id.
        let mut other = r.clone();
        other.audit_record_id = Some(uuid::Uuid::new_v4());
        assert_ne!(id, Notice::lease_revoked(&other).event_id);
        for k in [
            NoticeKind::Pending,
            NoticeKind::Decided,
            NoticeKind::Expired,
        ] {
            assert_ne!(id, event_id_for(k, "33333333-3333-4333-8333-333333333333"));
            assert_eq!(k.stream(), NoticeStream::Approvals);
        }
        // Without a record: the count, the top leases, the time and the nonce, still stable
        // for one revocation.
        let mut unrecorded = r.clone();
        unrecorded.audit_record_id = None;
        assert_eq!(
            unrecorded.event_key(),
            "revoked=3;l1@1780000000000000000;44444444-4444-4444-8444-444444444444"
        );
        assert_eq!(
            Notice::lease_revoked(&unrecorded).event_id,
            Notice::lease_revoked(&unrecorded).event_id
        );
        // Another request with the same tops at the same instant draws another nonce, and
        // one that revoked another count differs too.
        let mut twin = unrecorded.clone();
        twin.nonce = uuid::Uuid::new_v4();
        assert_ne!(
            Notice::lease_revoked(&unrecorded).event_id,
            Notice::lease_revoked(&twin).event_id
        );
        let mut more = unrecorded.clone();
        more.revoked = 4;
        assert_ne!(unrecorded.event_key(), more.event_key());
        assert_eq!(
            NoticeKind::parse("lease.revoked"),
            Some(NoticeKind::LeaseRevoked)
        );
        assert_eq!(NoticeKind::LeaseRevoked.stream(), NoticeStream::Leases);
        assert_eq!(NoticeStream::Leases.kind_prefix(), "lease.");
    }

    /// A store with the chain `r > a > (a1, a2)` and `r > b`, and a second chain `s`.
    fn tree() -> SqliteLeaseStore {
        use attenuo_audit::LeaseRegistry;
        let store = SqliteLeaseStore::open_in_memory().unwrap();
        let exp = OffsetDateTime::now_utc() + time::Duration::hours(1);
        for (id, parent) in [
            ("r", None),
            ("a", Some("r")),
            ("a1", Some("a")),
            ("a2", Some("a")),
            ("b", Some("r")),
            ("s", None),
        ] {
            store
                .register(&LeaseId::new(id), parent.map(LeaseId::new).as_ref(), exp)
                .unwrap();
        }
        store
    }

    fn ids(v: &[&str]) -> Vec<LeaseId> {
        v.iter().map(|s| LeaseId::new(*s)).collect()
    }

    /// The tops of a revocation are the matches whose parent it did not revoke, and their
    /// chains are named once each.
    #[test]
    fn tops_are_the_matches_not_covered_by_another_and_name_their_chains() {
        let store = tree();
        // By id: the lease named, whatever was revoked under it.
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &ids(&["a"]), &[]);
        assert_eq!((tops, chains, cut), (ids(&["a"]), ids(&["r"]), false));
        // A user selector matching a, a1 and s: a1 is under a, so a and s are the tops.
        let (tops, chains, cut) = LeaseRevocation::tops(
            &store,
            &ids(&["a", "a1", "s"]),
            &ids(&["a", "a1", "s", "a2"]),
        );
        assert_eq!(
            (tops, chains, cut),
            (ids(&["a", "s"]), ids(&["r", "s"]), false)
        );
        // Two matches of one chain whose parent was revoked before: both tops, one chain.
        let (tops, chains, _) =
            LeaseRevocation::tops(&store, &ids(&["a1", "a2"]), &ids(&["a1", "a2"]));
        assert_eq!((tops, chains), (ids(&["a1", "a2"]), ids(&["r"])));
        // An unknown lease is a top of its own chain.
        let (tops, chains, _) = LeaseRevocation::tops(&store, &ids(&["gone"]), &[]);
        assert_eq!((tops, chains), (ids(&["gone"]), ids(&["gone"])));
    }

    #[test]
    fn tops_are_cut_at_the_cap_and_say_so() {
        use attenuo_audit::LeaseRegistry;
        let store = SqliteLeaseStore::open_in_memory().unwrap();
        let exp = OffsetDateTime::now_utc() + time::Duration::hours(1);
        let roots: Vec<LeaseId> = (0..MAX_LEASE_NOTICE_IDS + 5)
            .map(|i| LeaseId::new(format!("root-{i:04}")))
            .collect();
        for r in &roots {
            store.register(r, None, exp).unwrap();
        }
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &roots, &roots);
        assert!(cut);
        assert_eq!(tops.len(), MAX_LEASE_NOTICE_IDS);
        assert_eq!(tops, roots[..MAX_LEASE_NOTICE_IDS].to_vec());
        assert_eq!(chains, tops);
        let (tops, _, cut) = LeaseRevocation::tops(&store, &roots[..MAX_LEASE_NOTICE_IDS], &roots);
        assert_eq!((tops.len(), cut), (MAX_LEASE_NOTICE_IDS, false));
    }

    /// Parents are read in batches, so a long chain and a wide tree give the right tops and
    /// chains (no timing is asserted).
    #[test]
    fn tops_of_hundreds_of_delegated_leases_are_read_in_batches() {
        use attenuo_audit::LeaseRegistry;
        let store = SqliteLeaseStore::open_in_memory().unwrap();
        let exp = OffsetDateTime::now_utc() + time::Duration::hours(1);
        // A chain 450 deep: d0000 > d0001 > ... > d0449.
        let deep: Vec<LeaseId> = (0..450).map(|i| LeaseId::new(format!("d{i:04}"))).collect();
        for (i, l) in deep.iter().enumerate() {
            let parent = i.checked_sub(1).map(|p| deep[p].clone());
            store.register(l, parent.as_ref(), exp).unwrap();
        }
        // A root with 450 children, and 450 more roots.
        let root = LeaseId::new("w");
        store.register(&root, None, exp).unwrap();
        let kids: Vec<LeaseId> = (0..450).map(|i| LeaseId::new(format!("w{i:04}"))).collect();
        for k in &kids {
            store.register(k, Some(&root), exp).unwrap();
        }
        // A user selector matching the whole deep chain: only its first lease is a top.
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &deep, &deep);
        assert_eq!(
            (tops, chains, cut),
            (ids(&["d0000"]), ids(&["d0000"]), false)
        );
        // Matching the deep chain from the middle down, with nothing above revoked: the
        // middle lease is the top and its chain is the root far above it.
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &deep[300..], &deep[300..]);
        assert_eq!(
            (tops, chains, cut),
            (ids(&["d0300"]), ids(&["d0000"]), false)
        );
        // Matching the children but not the root: each child is a top, cut at the cap, and
        // they share one chain.
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &kids, &kids);
        assert!(cut);
        assert_eq!(tops, kids[..MAX_LEASE_NOTICE_IDS].to_vec());
        assert_eq!(chains, ids(&["w"]));
        // Root and children matched together: the root alone is the top.
        let mut all = vec![root.clone()];
        all.extend(kids.iter().cloned());
        let (tops, chains, cut) = LeaseRevocation::tops(&store, &all, &all);
        assert_eq!((tops, chains, cut), (ids(&["w"]), ids(&["w"]), false));
        let refs: Vec<&LeaseId> = deep.iter().chain(kids.iter()).collect();
        let parents = store.parents(&refs).unwrap();
        assert_eq!(parents.len(), 900);
        assert_eq!(parents[&deep[0]], None);
        assert_eq!(parents[&deep[449]], Some(deep[448].clone()));
    }

    /// Operator-typed text is cut in the notice only, at a character boundary, with a marker.
    #[test]
    fn operator_text_is_capped_in_the_notice_at_a_character_boundary() {
        assert_eq!(cap_notice_text("short"), "short");
        let exact = "x".repeat(MAX_NOTICE_TEXT_BYTES);
        assert_eq!(
            cap_notice_text(&exact),
            exact.as_str(),
            "a full 1024 is kept"
        );
        // A 3-byte character across the cut point is dropped whole.
        let long = format!("{}{}", "a".repeat(1019), "\u{20ac}".repeat(10));
        let cut = cap_notice_text(&long);
        assert!(cut.len() <= MAX_NOTICE_TEXT_BYTES, "{}", cut.len());
        assert!(cut.ends_with(CUT_MARKER));
        assert_eq!(cut, format!("{}{CUT_MARKER}", "a".repeat(1019)));
        let mut r = revocation();
        r.reason = "r".repeat(5000);
        r.selector = Some(json!({"user": "u".repeat(5000)}));
        let v = lease_notice_json("e", &r);
        let reason = v["reason"].as_str().unwrap();
        assert_eq!(reason.len(), MAX_NOTICE_TEXT_BYTES);
        assert!(reason.ends_with(CUT_MARKER));
        assert_eq!(
            v["selector"]["user"].as_str().unwrap().len(),
            MAX_NOTICE_TEXT_BYTES
        );
        r.selector = Some(json!({"chain_id": "c".repeat(2000)}));
        let v = lease_notice_json("e", &r);
        assert!(v["selector"]["chain_id"]
            .as_str()
            .unwrap()
            .ends_with(CUT_MARKER));
        // The value itself is left whole for the audit record and the response.
        assert_eq!(r.reason.len(), 5000);
        // A session selector's own members are kept.
        r.selector = Some(json!({"session_tag": "t", "chain_ids": ["c1"]}));
        assert_eq!(
            lease_notice_json("e", &r)["selector"],
            json!({"session_tag": "t", "chain_ids": ["c1"]})
        );
    }

    #[test]
    fn one_secret_for_both_notifiers_is_a_warning_naming_the_variable() {
        let a = NotifySection::new("https://hooks.example/approvals");
        let mut l = LeaseNotifySection::with_url("https://hooks.example/revoked");
        assert_eq!(crate::config::shared_notify_secret(&a, &l), None);
        l.secret_env = a.secret_env.clone();
        let w = crate::config::shared_notify_secret(&a, &l).unwrap();
        assert!(w.contains("$ATTENUO_APPROVAL_NOTIFY_SECRET"), "{w}");
        assert!(
            w.contains("[leases.notify]") && w.contains("[approvals.notify]"),
            "{w}"
        );
    }

    #[test]
    fn lease_config_validation_names_its_section_and_its_secret() {
        let mut c = LeaseNotifySection::with_url("https://hooks.example/revoked");
        c.validate().unwrap();
        assert_eq!(c.secret_env, "ATTENUO_LEASE_NOTIFY_SECRET");
        assert_eq!(c.section(), "[leases.notify]");
        for bad in ["ftp://hooks.example/", "https://user:pw@hooks.example/"] {
            c.url = bad.into();
            let e = c.validate().unwrap_err().to_string();
            assert!(e.starts_with("[leases.notify] url"), "{e}");
        }
        c.url = "https://hooks.example/".into();
        c.headers.insert("X-Attenuo-Event".into(), "E".into());
        assert!(c.validate().is_err());
        c.headers.clear();
        c.queue_capacity = 0;
        let e = c.validate().unwrap_err().to_string();
        assert!(e.starts_with("[leases.notify] queue_capacity"), "{e}");
        c.queue_capacity = 1;
        c.outbox_retention_seconds = 0;
        assert!(c.validate().is_err());
        // The approval section keeps its own default and name.
        let a = NotifySection::new("https://hooks.example/");
        assert_eq!(a.secret_env, "ATTENUO_APPROVAL_NOTIFY_SECRET");
        assert_eq!(a.section(), "[approvals.notify]");
    }

    /// The two notifiers share the outbox and keep apart: each delivers only its own backlog
    /// after a restart, counts only its own rows, and a revocation that changed nothing sends
    /// nothing.
    #[test]
    fn each_notifier_delivers_only_its_own_rows_from_a_shared_outbox() {
        let (store, approval_events) = store_with_open_rows(3);
        let r = revocation();
        let lease_notice = Notice::lease_revoked(&r);
        let now = OffsetDateTime::now_utc();
        store
            .outbox_insert(
                NewNotice {
                    event_id: &lease_notice.event_id,
                    kind: lease_notice.kind.as_str(),
                    approval_id: &lease_notice.about,
                    body: &lease_notice.body,
                },
                now,
            )
            .unwrap()
            .unwrap();
        let limits = SinkLimits {
            capacity: 8,
            max_lag: Duration::from_secs(3600),
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        };
        let metrics = Metrics::new();
        let leases_got = Arc::new(Recorder::default());
        let ln = LeaseNotifier::with_deliver(
            Box::new(RecorderRef(leases_got.clone())),
            limits,
            3,
            Duration::from_secs(3600),
            metrics.clone(),
            store.clone(),
            attenuo_core::clock::system_clock(),
            None,
        )
        .unwrap();
        wait_until(|| !leases_got.got.lock().unwrap().is_empty());
        // Changed nothing: nothing to tell.
        let mut nothing = r.clone();
        nothing.revoked = 0;
        nothing.audit_record_id = Some(uuid::Uuid::new_v4());
        ln.revoked(&nothing);
        // A fresh revocation is queued as stored.
        let mut fresh = r.clone();
        fresh.audit_record_id = Some(uuid::Uuid::new_v4());
        ln.revoked(&fresh);
        wait_until(|| leases_got.got.lock().unwrap().len() == 2);
        ln.shutdown(Duration::from_secs(5));
        assert_eq!(
            *leases_got.got.lock().unwrap(),
            vec![
                lease_notice.event_id.clone(),
                Notice::lease_revoked(&fresh).event_id
            ]
        );
        // The approval rows were left alone.
        assert_eq!(store.outbox_open_count_of("approval.").unwrap(), 3);
        assert_eq!(store.outbox_open_count_of("lease.").unwrap(), 0);
        let text = metrics.render();
        assert!(
            text.contains("attenuo_lease_notify_delivered_total 2\n"),
            "{text}"
        );
        assert!(
            text.contains("attenuo_lease_notify_outbox_rows 0\n"),
            "{text}"
        );
        assert!(
            text.contains("attenuo_approval_notify_delivered_total 0\n"),
            "{text}"
        );
        // And the approval notifier, started on the same store, delivers only its own.
        let approvals_got = Arc::new(Recorder::default());
        let (an, _) = start(&store, &approvals_got, 8);
        wait_until(|| approvals_got.got.lock().unwrap().len() >= approval_events.len());
        an.shutdown(Duration::from_secs(5));
        assert_eq!(*approvals_got.got.lock().unwrap(), approval_events);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
    }

    /// A tenant's notices carry event ids of their own: the same approval gives another id in
    /// each tenant, and the platform's ids are as they were (the default tenant's are the
    /// platform's).
    #[test]
    fn a_tenants_event_ids_are_its_own() {
        let a = approval(ApprovalState::Pending);
        let alpha = TenantId::parse("alpha").unwrap();
        let beta = TenantId::parse("beta").unwrap();
        let platform = Notice::new(NoticeKind::Pending, &a).event_id;
        assert_eq!(platform, event_id_for(NoticeKind::Pending, &a.id));
        assert_eq!(
            Notice::new_in(Some(&TenantId::default_tenant()), NoticeKind::Pending, &a).event_id,
            platform
        );
        let of_alpha = Notice::new_in(Some(&alpha), NoticeKind::Pending, &a).event_id;
        let of_beta = Notice::new_in(Some(&beta), NoticeKind::Pending, &a).event_id;
        assert_ne!(of_alpha, platform);
        assert_ne!(of_alpha, of_beta);
        assert_eq!(
            of_alpha,
            event_id_in(Some(&alpha), NoticeKind::Pending, &a.id)
        );
    }

    /// Records the background work its deliveries run as.
    struct JobRecorder(Arc<Mutex<Vec<Option<attenuo_audit::BackgroundJob>>>>);

    #[async_trait]
    impl Deliver<Notice> for JobRecorder {
        async fn deliver(&self, _: &Notice) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push(attenuo_audit::BackgroundJob::current());
            Ok(())
        }
    }

    /// A tenant's notifier delivers and settles on its thread as notify work, never as a
    /// request; the platform's runs as it always did, as no background work.
    #[test]
    fn a_tenants_notifier_thread_runs_as_notify_work() {
        for (owner, want) in [
            (
                NotifierOwner {
                    tenant: Some(TenantId::parse("alpha").unwrap()),
                    counters: Some(Arc::default()),
                },
                Some(attenuo_audit::BackgroundJob::Notify),
            ),
            (NotifierOwner::default(), None),
        ] {
            let (store, events) = store_with_open_rows(2);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let limits = SinkLimits {
                capacity: 8,
                max_lag: Duration::from_secs(3600),
                backoff: Backoff {
                    initial: Duration::from_millis(1),
                    max: Duration::from_millis(5),
                },
            };
            let n = ApprovalNotifier::with_deliver_owned(
                Box::new(JobRecorder(seen.clone())),
                limits,
                3,
                Duration::from_secs(3600),
                Metrics::new(),
                store.clone(),
                attenuo_core::clock::system_clock(),
                None,
                owner,
            )
            .unwrap();
            wait_until(|| seen.lock().unwrap().len() >= events.len());
            n.shutdown(Duration::from_secs(5));
            assert!(seen.lock().unwrap().iter().all(|j| *j == want), "{want:?}");
        }
    }

    /// A tenant's webhook checks each request's URL against `[tenancy] egress_allow` before it
    /// sends: a literal address outside every range is refused, and its listener is never
    /// connected to, though the client could reach it.
    #[tokio::test]
    async fn a_tenant_webhook_sends_nothing_where_egress_does_not_allow() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let allow = crate::tenancy::egress::EgressAllow::parse(&["10.0.0.0/8".to_owned()]).unwrap();
        let secret = || zeroize::Zeroizing::new(vec![b's'; NOTIFY_SECRET_MIN_LEN]);
        // The client is never made for a URL the rule refuses.
        let Err(why) = WebhookNotify::for_tenant(
            NoticeStream::Approvals,
            "alpha",
            &format!("http://{addr}/hook"),
            secret(),
            Duration::from_secs(5),
            Egress::new(allow.clone()),
        ) else {
            panic!("a notifier was made for a URL outside egress_allow");
        };
        assert!(why.to_string().contains("egress_allow"), "{why}");
        // One made for an allowed URL checks each request's URL again before it sends.
        let w = WebhookNotify::for_tenant(
            NoticeStream::Approvals,
            "alpha",
            "http://10.1.2.3/hook",
            secret(),
            Duration::from_secs(5),
            Egress::new(allow),
        )
        .unwrap();
        // The secret is held where it is zeroed when the notifier is dropped.
        let _: &zeroize::Zeroizing<Vec<u8>> = &w.secret;
        let w = WebhookNotify {
            url: format!("http://{addr}/hook"),
            ..w
        };
        let notice = Notice::new(NoticeKind::Pending, &approval(ApprovalState::Pending));
        let why = w.deliver(&notice).await.unwrap_err();
        // The one text of every refusal: nothing of the reason.
        assert_eq!(why, crate::tenancy::egress::REFUSED);
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the listener was connected to"
        );
    }

    /// Store an open approval notice in `store` directly, as a notifier that queues nothing
    /// (a held one) does: its event id.
    fn store_open_row(store: &SqliteLeaseStore, about: &str) -> String {
        let mut a = approval(ApprovalState::Pending);
        a.id = about.to_owned();
        let notice = Notice::new(NoticeKind::Pending, &a);
        store
            .outbox_insert(
                NewNotice {
                    event_id: &notice.event_id,
                    kind: notice.kind.as_str(),
                    approval_id: &notice.about,
                    body: &notice.body,
                },
                OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();
        notice.event_id
    }

    fn quick_limits() -> SinkLimits {
        SinkLimits {
            capacity: 8,
            max_lag: Duration::from_secs(3600),
            backoff: Backoff {
                initial: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
        }
    }

    /// Gated (every node of a cluster), a backlog read refused for now waits out its backoff
    /// too: the term is looked at often, the store is not read again before the wait is over.
    ///
    /// The delivery thread starts before the queue is gated, and a notifier that drains at
    /// start reads once ungated; the new term then reads at once, with its count of refused
    /// reads started again (`OutboxSettle::begin_term`). The test makes that read happen
    /// every time, and measures the waits between the reads of the term only.
    #[test]
    fn a_gated_backlog_read_refused_for_now_waits_out_its_backoff() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let l = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        rt.block_on(l.ensure_ready());
        let (store, _) = store_with_open_rows(2);
        let (settle, busy) = busy_settle(&store, 1_000, 0);
        let recorder = Arc::new(Recorder::default());
        let queue = Queue::start_owned(
            Box::new(RecorderRef(recorder.clone())),
            quick_limits(),
            NoticeStream::Approvals.role(3),
            Metrics::new(),
            Some(Box::new(settle)),
            QueueOwner::default(),
        )
        .unwrap();
        // The read before the gate, refused too.
        wait_until(|| busy.reads.load(Ordering::Acquire) >= 1);
        queue.gate(crate::cluster::Workers::of(&l));
        let in_term = || {
            busy.read_at
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, scope)| scope.is_some())
                .map(|(at, _)| *at)
                .collect::<Vec<_>>()
        };
        // The term's first read, then three more: after 100, 200 and 400 ms, not one every
        // look at the term.
        wait_until(|| in_term().len() >= 4);
        queue.shutdown(Duration::from_secs(1));
        let at = in_term();
        for (i, want) in [100, 200, 400].into_iter().enumerate() {
            let gap = at[i + 1] - at[i];
            assert!(
                gap >= Duration::from_millis(want),
                "read {} of the term came {gap:?} after the one before, not {want} ms",
                i + 2
            );
        }
        assert!(recorder.got.lock().unwrap().is_empty());
    }

    /// Each new term starts its count of refused reads again, and keeps nothing of an earlier
    /// term as queued.
    #[test]
    fn a_new_term_starts_its_count_of_refused_reads_again() {
        let (store, _) = store_with_open_rows(1);
        let (settle, _) = busy_settle(&store, 0, 0);
        settle
            .backlog
            .failed_reads
            .store(BACKLOG_RETRY_TRIES, Ordering::Release);
        settle.backlog.queued().insert(42);
        assert!(settle.begin_term((2, 1), &|| {}).is_empty());
        assert_eq!(settle.backlog.failed_reads.load(Ordering::Acquire), 0);
        assert!(settle.backlog.queued().is_empty());
        assert!(settle.backlog.is_draining());
    }

    /// The store is read without the cursor locked, so a request that stores a notice
    /// meanwhile does not wait; a notice left to the drain during the read is read before
    /// the drain ends.
    #[test]
    fn a_notice_left_to_the_drain_while_it_read_is_read_before_the_drain_ends() {
        let (store, _) = store_with_open_rows(0);
        let (settle, busy) = busy_settle(&store, 0, 0);
        settle.backlog.draining.store(true, Ordering::Release);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *busy.hold_read.lock().unwrap() = Some((done_tx, release_rx));
        let settle = Arc::new(settle);
        let reader = {
            let s = settle.clone();
            std::thread::spawn(move || s.next_backlog(4))
        };
        done_rx.recv().unwrap();
        // The read found nothing; a request stores a notice and leaves it to the drain.
        let mut cursor = settle
            .backlog
            .cursor
            .try_lock()
            .expect("the cursor is not locked during the read");
        let event = store_open_row(&store, "left-to-the-drain");
        cursor.stored += 1;
        drop(cursor);
        release_tx.send(()).unwrap();
        let got: Vec<String> = reader
            .join()
            .unwrap()
            .into_iter()
            .map(|n| n.event_id)
            .collect();
        assert_eq!(got, [event]);
        assert!(settle.backlog.is_draining());
    }

    /// A notice a request stores while a drain's read runs is left to the drain, which reads
    /// again before it ends: the read found nothing, yet the notice is handed.
    #[test]
    fn a_notice_stored_while_a_drain_reads_is_handed_by_that_drain() {
        let (store, _) = store_with_open_rows(0);
        let (settle, busy) = busy_settle(&store, 0, 0);
        settle.backlog.draining.store(true, Ordering::Release);
        let queue = Queue::unstarted(
            quick_limits(),
            NoticeStream::Approvals.role(3),
            Metrics::new(),
            None,
            QueueOwner::default(),
        );
        let emitter = Emitter {
            stream: NoticeStream::Approvals,
            queue: queue.handle(),
            store: store.clone(),
            metrics: Metrics::new(),
            clock: attenuo_core::clock::system_clock(),
            backlog: settle.backlog.clone(),
            gated: false,
            owner: NotifierOwner::default(),
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *busy.hold_read.lock().unwrap() = Some((done_tx, release_rx));
        let settle = Arc::new(settle);
        let reader = {
            let s = settle.clone();
            std::thread::spawn(move || s.next_backlog(4))
        };
        done_rx.recv().unwrap();
        let mut a = approval(ApprovalState::Pending);
        a.id = "stored-during-the-read".to_owned();
        let notice = Notice::new(NoticeKind::Pending, &a);
        let event = notice.event_id.clone();
        emitter.emit(notice);
        assert_eq!(queue.status().queued, 0, "left to the drain, not queued");
        release_tx.send(()).unwrap();
        let got: Vec<String> = reader
            .join()
            .unwrap()
            .into_iter()
            .map(|n| n.event_id)
            .collect();
        assert_eq!(got, [event]);
    }

    /// A row stored after the drain ended, where no running notifier queued it (a held one's,
    /// say), is delivered by the next sweep; the sweeps after it send nothing again.
    #[test]
    fn a_row_stored_after_the_drain_ended_is_delivered_by_the_next_sweep() {
        let (store, events) = store_with_open_rows(1);
        let (mut settle, busy) = busy_settle(&store, 0, 0);
        settle.sweep_every = Duration::from_millis(20);
        let recorder = Arc::new(Recorder::default());
        let queue = Queue::start_owned(
            Box::new(RecorderRef(recorder.clone())),
            quick_limits(),
            NoticeStream::Approvals.role(3),
            Metrics::new(),
            Some(Box::new(settle)),
            QueueOwner::default(),
        )
        .unwrap();
        wait_until(|| !recorder.got.lock().unwrap().is_empty());
        let late = store_open_row(&store, "stored-late");
        wait_until(|| recorder.got.lock().unwrap().len() >= 2);
        let reads = busy.reads.load(Ordering::Acquire);
        wait_until(|| busy.reads.load(Ordering::Acquire) >= reads + 3);
        queue.shutdown(Duration::from_secs(1));
        assert_eq!(*recorder.got.lock().unwrap(), [events[0].clone(), late]);
        assert_eq!(store.outbox_open_count().unwrap(), 0);
    }

    /// A sweep skips the rows queued now; a row whose final settle could not be written is
    /// out of the queue all the same, so a sweep reads it again.
    #[test]
    fn a_sweep_skips_the_rows_queued_now() {
        let (store, _) = store_with_open_rows(2);
        let (settle, busy) = busy_settle(&store, 0, 0);
        let first = settle.next_backlog(4);
        assert_eq!(first.len(), 2);
        assert!(settle.next_backlog(4).is_empty());
        assert!(!settle.backlog.is_draining());
        // Both open, both queued: a sweep finds nothing to hand.
        settle.begin_sweep();
        assert!(settle.next_backlog(4).is_empty());
        settle.settled(
            &first[0],
            Settled::Retry {
                attempts: 1,
                wait: Duration::ZERO,
            },
        );
        settle.begin_sweep();
        assert!(
            settle.next_backlog(4).is_empty(),
            "a notice to try again stays queued"
        );
        // Delivered, but the store refuses the write every time.
        busy.fail_settles.store(u32::MAX, Ordering::Release);
        settle.settled(&first[0], Settled::Delivered);
        busy.fail_settles.store(0, Ordering::Release);
        settle.begin_sweep();
        let again: Vec<String> = settle
            .next_backlog(4)
            .into_iter()
            .map(|n| n.event_id)
            .collect();
        assert_eq!(again, [first[0].event_id.clone()]);
    }

    /// A tenant's outbox holds at most its cap of open notices: past it the oldest is given
    /// up and counted as dropped, and the notice of the request is stored all the same.
    #[test]
    fn a_tenants_outbox_gives_up_its_oldest_notices_past_its_cap() {
        let store = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
        let metrics = Metrics::new();
        let [counters, _] = metrics.tenant_notify("acme");
        let owner = NotifierOwner {
            tenant: Some(TenantId::parse("acme").unwrap()),
            counters: Some(counters.clone()),
        };
        let held = Channel::held(
            NoticeStream::Approvals,
            quick_limits(),
            3,
            metrics.clone(),
            store.clone(),
            attenuo_core::clock::system_clock(),
            false,
            owner,
        );
        TEST_OPEN_MAX.with(|m| m.set(Some(3)));
        let mut ids = Vec::new();
        for i in 0..5 {
            let mut a = approval(ApprovalState::Pending);
            a.id = format!("00000000-0000-4000-8000-{i:012}");
            held.emit.emit(Notice::new(NoticeKind::Pending, &a));
            ids.push(a.id);
        }
        TEST_OPEN_MAX.with(|m| m.set(None));
        let open: Vec<String> = store
            .outbox_open_between_of("approval.", 0, i64::MAX, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.approval_id)
            .collect();
        assert_eq!(open, ids[2..]);
        assert_eq!(counters.outbox_rows_now(), 3);
        let text = metrics.render();
        assert!(
            text.lines().any(|l| l.contains("dropped_total{")
                && l.contains("tenant=\"acme\"")
                && l.ends_with(" 2")),
            "{text}"
        );
    }

    /// The deliverer of a tenant's notifier is built only from settings that hold as a
    /// tenant's: its bounds and URL rule are checked there, whoever calls.
    #[test]
    fn a_tenant_webhook_is_built_only_from_settings_that_hold_as_a_tenants() {
        let allow = crate::tenancy::egress::EgressAllow::parse(&[
            "0.0.0.0/0".to_owned(),
            "hook.test".to_owned(),
        ])
        .unwrap();
        let t = TenantNotifier {
            owner: NotifierOwner::default(),
            secret: zeroize::Zeroizing::new(vec![b's'; NOTIFY_SECRET_MIN_LEN]),
            egress: Egress::new(allow),
        };
        let cfg = |extra: &str| -> NotifySection<ForApprovals> {
            toml::from_str(&format!("url = \"https://hook.test/hook\"\n{extra}")).unwrap()
        };
        assert!(webhook_for_tenant(NoticeStream::Approvals, &cfg(""), &t).is_ok());
        let plain: NotifySection<ForApprovals> =
            toml::from_str("url = \"http://hook.test/hook\"").unwrap();
        plain.validate().unwrap();
        let Err(why) = webhook_for_tenant(NoticeStream::Approvals, &plain, &t) else {
            panic!("plain http to a name is refused");
        };
        let why = why.to_string();
        assert!(why.contains("https://"), "{why}");
        let slow = cfg("timeout_seconds = 3600");
        slow.validate().unwrap();
        let Err(why) = webhook_for_tenant(NoticeStream::Approvals, &slow, &t) else {
            panic!("a timeout past its bound is refused");
        };
        let why = why.to_string();
        assert!(why.contains("timeout_seconds"), "{why}");
    }
}
