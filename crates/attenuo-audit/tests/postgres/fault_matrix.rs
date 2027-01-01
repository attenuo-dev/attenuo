//! The store half of the fault matrix of plan PR 10: every write path of the Postgres store
//! that the server uses, crossed with every fault a node meets while it writes, each cell
//! made deterministic with a hook armed on the path (no sleeps). After each cell the store
//! is read outside any node and the invariants of ADR-0037 are checked:
//!
//! 1. no change without its record and no record without its change (a path's change and
//!    its audit record are there both or neither);
//! 2. the answer is honest: a success means both are there, a "not applied" means neither,
//!    and only an answer of "outcome unknown" may leave the caller not knowing;
//! 3. the chain links, seq has no gap, the head names the newest row, and no row carries an
//!    epoch newer than the database's or older than the row before it (at most one node
//!    writes for an epoch, and a deposed node writes nothing after its successor);
//! 4. a pending record (a revocation's) is never also in the chain, and every one reaches
//!    the chain once the node leads again;
//! 5. at the end of each path the whole chain verifies.
//!
//! The faults are listed in [`Fault`], the paths in [`Path`]; the table of cells, with the
//! ones that do not apply and why, is in `docs/design/postgres-fault-suite.md`. The test of
//! each path prints its row of the table (`--nocapture`).

use std::collections::BTreeMap;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration as StdDuration;

use attenuo_audit::postgres::{CommitFault, DeliveryKind};
use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditError,
    AuditExportCursors, AuditLog, AuditSink, ChainOptions, ChangeUnit, ClusterStore,
    ExportProgress, ExportSinkSpec, ExportStart, Fence, FenceScope, Holder, HopLimit,
    InForceDigests, IssuedLease, LeaderLease, LeaderRole, LeaseRegistry, LeaseSelector, LeaseTree,
    PendingRecords, PostgresAudit, PostgresConfig, PostgresLeaseStore, RecordedChanges, RunLabel,
    RunLimits, RunState,
};
use attenuo_core::{Charge, LeaseId, LimitKind, Limits};
use attenuo_token::Issuer;
use serde_json::json;
use time::Duration;

use crate::audit::issuer;
use crate::cluster::Bare;
use crate::common::{chain, record, t0};
use crate::{sqlstate, wait_blocked};

/// One fault a node meets while it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fault {
    /// No fault: the control cell.
    None,
    /// The node lost its lease before the write began (its admission withdrawn, as the
    /// leadership loop does when a renewal fails).
    LeaseLostBefore,
    /// Lost inside the transaction, after the change and before its records.
    LeaseLostInside,
    /// Lost after every write of the transaction, just before its `COMMIT`.
    LeaseLostBeforeCommit,
    /// Lost right after the `COMMIT`: the write stands, the node's next write is refused.
    LeaseLostAfter,
    /// Another node takes the epoch over while the transaction holds the fence's share lock:
    /// the takeover waits for it, so the write commits at the old epoch, and every write of
    /// the deposed node after that is refused by the database.
    TakeoverInside,
    /// The transaction's backend is ended (a killed process, a database restart, a network
    /// cut the server noticed) before its records.
    ConnectionKilled,
    /// The connection goes before the `COMMIT` is sent.
    LostBeforeCommit,
    /// The server refuses the `COMMIT` (the deferred head trigger fails it).
    CommitRefused,
    /// The `COMMIT` goes through and its answer is lost.
    AnswerLost,
    /// The answer is lost and the lookup that would settle it fails too.
    AnswerAndLookupLost,
    /// The `COMMIT` comes back with the not-replicated warning (a standby did not confirm).
    NotReplicated,
    /// A lock the write needs (the epoch row, held as a takeover holds it) is not granted
    /// within `lock_timeout`.
    LockTimeout,
    /// A statement waits past `statement_timeout`.
    StatementTimeout,
}

pub(crate) const FAULTS: [Fault; 14] = [
    Fault::None,
    Fault::LeaseLostBefore,
    Fault::LeaseLostInside,
    Fault::LeaseLostBeforeCommit,
    Fault::LeaseLostAfter,
    Fault::TakeoverInside,
    Fault::ConnectionKilled,
    Fault::LostBeforeCommit,
    Fault::CommitRefused,
    Fault::AnswerLost,
    Fault::AnswerAndLookupLost,
    Fault::NotReplicated,
    Fault::LockTimeout,
    Fault::StatementTimeout,
];

impl Fault {
    /// Whether the change (and its record) must be in the store after the cell.
    fn lands(self) -> bool {
        matches!(
            self,
            Fault::None
                | Fault::LeaseLostAfter
                | Fault::TakeoverInside
                | Fault::AnswerLost
                | Fault::AnswerAndLookupLost
                | Fault::NotReplicated
        )
    }

    /// The answers the caller may get.
    fn allowed(self, seam: Seam) -> &'static [Kind] {
        use Kind::*;
        match self {
            Fault::None | Fault::LeaseLostAfter | Fault::TakeoverInside => &[Done],
            Fault::AnswerLost | Fault::AnswerAndLookupLost | Fault::NotReplicated => &[Unknown],
            Fault::LostBeforeCommit => &[Unknown],
            // Ended before the `COMMIT` of a plain write or an append (their hook is just
            // before it), the `COMMIT` is what fails, and a lost connection there leaves the
            // outcome open (ADR-0037 section 10); a unit sees the error at its records first.
            Fault::ConnectionKilled if seam != Seam::Unit => &[NotApplied, Unknown],
            _ => &[NotApplied],
        }
    }
}

/// Where a path's transaction can be reached by a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seam {
    /// A change unit (`RecordedChanges`, `ClusterChange`): hooks before its records are
    /// chained and before its commit; the log's commit faults.
    Unit,
    /// An append of records alone: a hook before its commit; the log's commit faults.
    Append,
    /// A plain write transaction of the store (`write_with`): a hook before its commit; the
    /// store's commit faults.
    Write,
}

/// What the caller was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Done,
    NotApplied,
    Unknown,
}

/// A write path of the store the server uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    Renewal,
    Issuance,
    ApprovalDecision,
    ApprovalCreation,
    ApprovalTake,
    Charge,
    Refund,
    Labels,
    Revocation,
    RevocationBySelector,
    Append,
    PendingRevocation,
    Promotion,
    KeyCeiling,
    ExportCursor,
    Delivery,
    NodeReport,
}

impl Path {
    pub(crate) fn seam(self) -> Seam {
        match self {
            Path::Append => Seam::Append,
            Path::PendingRevocation | Path::ExportCursor | Path::Delivery | Path::NodeReport => {
                Seam::Write
            }
            _ => Seam::Unit,
        }
    }

    /// Whether the path writes an audit record with its change.
    fn recorded(self) -> bool {
        !matches!(self, Path::ExportCursor | Path::Delivery | Path::NodeReport)
    }

    /// Why a cell does not apply to this path, if it does not.
    pub(crate) fn skip(self, fault: Fault) -> Option<&'static str> {
        if self == Path::NodeReport
            && matches!(
                fault,
                Fault::LeaseLostBefore
                    | Fault::LeaseLostInside
                    | Fault::LeaseLostBeforeCommit
                    | Fault::LeaseLostAfter
                    | Fault::TakeoverInside
                    | Fault::LockTimeout
                    | Fault::StatementTimeout
            )
        {
            return Some("not fenced: every node reports, leader or not");
        }
        if self.seam() == Seam::Write && fault == Fault::AnswerAndLookupLost {
            return Some("a plain write looks nothing up: the same cell as AnswerLost");
        }
        None
    }
}

/// The ids a run `n` acts on.
fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}
fn root(n: usize) -> String {
    format!("r{n}")
}
fn child(n: usize) -> String {
    format!("c{n}")
}

fn approval(n: usize) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id(&root(n)),
        lease: id(&child(n)),
        call_hash: format!("h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![],
        untrusted_args: vec![],
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", (&root(n), &child(n))),
        created_at: t0(),
        expires_at: t0() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn approver() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

fn calls(n: usize) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: id(&child(n)),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 10,
        usage: false,
    }]
}

/// The node under test: a real lease (30 s, so it never runs out on its own during a
/// cell), its handles, and a second node's lease that takes the epoch over in the
/// `TakeoverInside` cells.
struct Ctx {
    db: Bare,
    lease: Mutex<LeaderLease>,
    other: Mutex<Option<LeaderLease>>,
    fence: Fence,
    handles: Handles,
    signer: Issuer,
    /// The keys a key-ceiling run drops, by run.
    dropped: Mutex<BTreeMap<usize, Issuer>>,
    /// (epoch, term) the node acts in now.
    at: Mutex<(u64, u64)>,
    /// What an export cursor or delivery run writes, read before the fault is armed (a
    /// read after the lease is lost is refused): after, through, its hash.
    prepared: Mutex<Option<(u64, u64, String)>>,
}

/// The store handles a path writes through, opened on one config.
struct Handles {
    store: PostgresLeaseStore,
    log: Arc<PostgresAudit>,
    cluster: ClusterStore,
}

impl Handles {
    fn open(config: &PostgresConfig, fence: &Fence, node: &str, signer: &Issuer) -> Self {
        let log = Arc::new(
            PostgresAudit::open(config, fence)
                .expect("open the audit log")
                .with_drain_interval(StdDuration::from_secs(3600))
                .with_checkpointing(signer.detached_signer(), 1_000)
                .with_delivery_sink("matrix-sink"),
        );
        let cluster = ClusterStore::open(config, fence, node)
            .expect("open the cluster store")
            .with_records(Arc::clone(&log));
        Self {
            store: PostgresLeaseStore::open(config, fence).expect("open the store"),
            log,
            cluster,
        }
    }
}

impl Ctx {
    fn new(test: &str) -> Option<Self> {
        let db = Bare::new(test)?;
        let mut lease = db.lease("a", 30_000, 1_000, 1_000);
        assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
        let other = db.lease("b", 30_000, 1_000, 1_000);
        let fence = lease.fence();
        fence.require_admission();
        let signer = issuer();
        let handles = Handles::open(&db.config, &fence, lease.node_id(), &signer);
        let ctx = Self {
            db,
            lease: Mutex::new(lease),
            other: Mutex::new(Some(other)),
            fence,
            handles,
            signer,
            dropped: Mutex::new(BTreeMap::new()),
            at: Mutex::new((1, 0)),
            prepared: Mutex::new(None),
        };
        ctx.admit_next(1);
        Some(ctx)
    }

    /// Admit the node in a new term at `epoch` (its takeover, in short).
    fn admit_next(&self, epoch: u64) {
        let mut at = self.at.lock().unwrap();
        let term = at.1 + 1;
        assert!(self.fence.begin_takeover(epoch, term, 1));
        assert!(self.fence.open_background(epoch, term, 1));
        assert!(self.fence.admit(epoch, term, 1));
        *at = (epoch, term);
    }

    /// Run `f` in the node's current term, as a request admitted now does.
    fn scoped<R>(&self, f: impl FnOnce() -> R) -> R {
        let (epoch, term) = *self.at.lock().unwrap();
        FenceScope::Term { term, epoch }.run(f)
    }

    /// One bigint the database's owner reads, outside any node.
    fn value(&self, sql: &str) -> i64 {
        self.db.value(sql)
    }

    /// Whether the record with id `rid` is in the chain or pending.
    fn recorded(&self, rid: &str) -> bool {
        self.value(&format!(
            "SELECT (SELECT count(*) FROM audit WHERE record_id = '{rid}') + \
             (SELECT count(*) FROM audit_pending WHERE record_id = '{rid}')"
        )) > 0
    }

    /// The invariants every cell leaves true (module docs, 3 and 4).
    fn invariants(&self, cell: &str) {
        let n = self.value("SELECT count(*) FROM audit");
        let (lo, hi) = (
            self.value("SELECT coalesce(min(seq), 0) FROM audit"),
            self.value("SELECT coalesce(max(seq), 0) FROM audit"),
        );
        assert_eq!(n, if n == 0 { 0 } else { hi - lo + 1 }, "{cell}: a gap");
        assert_eq!(
            self.value("SELECT seq FROM audit_head"),
            hi,
            "{cell}: the head is not the newest row"
        );
        assert_eq!(
            self.value(
                "SELECT count(*) FROM audit_head h WHERE h.seq > 0 AND NOT EXISTS \
                 (SELECT 1 FROM audit a WHERE a.seq = h.seq AND a.entry_hash = h.entry_hash)"
            ),
            0,
            "{cell}: the head names another hash"
        );
        assert_eq!(
            self.value(
                "SELECT count(*) FROM audit a JOIN audit p ON p.seq = a.seq - 1 \
                 WHERE a.prev_hash <> p.entry_hash"
            ),
            0,
            "{cell}: a row does not link"
        );
        assert_eq!(
            self.value(
                "SELECT count(*) FROM audit a JOIN audit p ON p.seq = a.seq - 1 \
                 WHERE a.epoch < p.epoch"
            ),
            0,
            "{cell}: a row of an older epoch after one of a newer epoch"
        );
        assert_eq!(
            self.value(
                "SELECT count(*) FROM audit a WHERE a.epoch > (SELECT epoch FROM cluster_epoch)"
            ),
            0,
            "{cell}: a row of an epoch the database has not reached"
        );
        assert_eq!(
            self.value(
                "SELECT count(*) FROM audit_pending p WHERE EXISTS \
                 (SELECT 1 FROM audit a WHERE a.record_id = p.record_id)"
            ),
            0,
            "{cell}: a record both pending and chained"
        );
    }

    /// Lead again after another node took the epoch over: the lease is run out, this node
    /// takes it, and is admitted in a new term.
    fn lead_again(&self) {
        self.db.run_out();
        let role = self.lease.lock().unwrap().tick().unwrap();
        let LeaderRole::Leader { epoch } = role else {
            panic!("the node did not lead again: {role:?}");
        };
        self.admit_next(epoch);
    }
}

/// Classify the answer of a unit's commit.
fn unit_answer(r: Result<(), attenuo_audit::ChangeFailed>) -> (Kind, String) {
    match r {
        Ok(()) => (Kind::Done, String::new()),
        Err(f) if f.applied => (Kind::Unknown, f.error.to_string()),
        Err(f) => (Kind::NotApplied, f.error.to_string()),
    }
}

/// Classify the answer of an append.
fn append_answer<T>(r: Result<T, AuditError>) -> (Kind, String) {
    match r {
        Ok(_) => (Kind::Done, String::new()),
        Err(e @ AuditError::OutcomeUnknown { .. }) => (Kind::Unknown, e.to_string()),
        Err(e) => (Kind::NotApplied, e.to_string()),
    }
}

/// Classify the answer of a plain write: refused by the fence, or by an error the server
/// sent of a class that rolls back, is not applied; any other error leaves it open.
fn write_answer<T>(r: Result<T, AuditError>) -> (Kind, String) {
    match r {
        Ok(_) => (Kind::Done, String::new()),
        Err(e @ (AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. })) => {
            (Kind::NotApplied, e.to_string())
        }
        Err(e) => {
            let class = sqlstate(&e).map(|c| c[..2].to_owned());
            let rolled_back = matches!(
                class.as_deref(),
                Some("23" | "P0" | "40" | "22" | "42" | "55" | "54" | "0A" | "25")
            ) || sqlstate(&e).as_deref() == Some("57014");
            (
                if rolled_back {
                    Kind::NotApplied
                } else {
                    Kind::Unknown
                },
                e.to_string(),
            )
        }
    }
}

const OPTS: ChainOptions = ChainOptions {
    slack: false,
    synced: true,
};

/// What run `n` of `path` writes, set up before the cell's fault is armed.
fn setup(ctx: &Ctx, h: &Handles, path: Path, n: usize) {
    let exp = t0() + Duration::hours(1);
    let leases = || {
        h.store.register(&id(&root(n)), None, exp).unwrap();
        h.store
            .register(&id(&child(n)), Some(&id(&root(n))), exp)
            .unwrap();
    };
    match path {
        Path::Renewal
        | Path::ApprovalCreation
        | Path::Charge
        | Path::Labels
        | Path::Revocation
        | Path::RevocationBySelector
        | Path::PendingRevocation => leases(),
        Path::ApprovalDecision => {
            leases();
            h.store.create_approval(&approval(n)).unwrap();
        }
        Path::ApprovalTake => {
            leases();
            h.store.create_approval(&approval(n)).unwrap();
            h.store
                .decide_approval(&approval(n).id, true, &approver(), t0())
                .unwrap();
        }
        Path::Refund => {
            leases();
            h.store.charge(&format!("d-{n}"), &calls(n), t0()).unwrap();
        }
        Path::KeyCeiling => {
            ctx.dropped.lock().unwrap().insert(n, issuer());
        }
        Path::ExportCursor => {
            h.log.append(record(10_000 + n)).unwrap();
            let cursor = h.log.export_cursor("matrix").unwrap().unwrap();
            let head = h.log.head().unwrap().unwrap();
            *ctx.prepared.lock().unwrap() =
                Some((cursor.delivered_seq, head.seq, head.entry_hash.clone()));
        }
        Path::Delivery => {
            h.log.append(record(10_000 + n)).unwrap();
            h.log
                .checkpoint_if_new(time::OffsetDateTime::now_utc())
                .unwrap();
            let cp = h.log.last_checkpoint().unwrap().unwrap();
            *ctx.prepared.lock().unwrap() = Some((0, cp.seq, cp.head_hash.clone()));
        }
        Path::Issuance | Path::Append | Path::Promotion | Path::NodeReport => {}
    }
}

/// What the change of run `n` touches, read now (as the node, in its term).
fn observe(ctx: &Ctx, h: &Handles, path: Path, n: usize) -> String {
    let s = &h.store;
    match path {
        Path::Renewal | Path::Revocation | Path::RevocationBySelector | Path::PendingRevocation => {
            format!(
                "{:?} {:?}",
                LeaseTree::get(s, &id(&root(n))).unwrap(),
                LeaseTree::get(s, &id(&child(n))).unwrap()
            )
        }
        Path::Issuance => format!(
            "{:?} {:?}",
            LeaseTree::get(s, &id(&format!("i{n}"))).unwrap(),
            s.hop_limits(&id(&format!("i{n}"))).unwrap()
        ),
        Path::ApprovalDecision | Path::ApprovalCreation | Path::ApprovalTake => {
            format!("{:?}", s.approval(&approval(n).id).unwrap())
        }
        Path::Charge | Path::Refund => format!("{:?}", s.budget_used(&calls(n)).unwrap()),
        Path::Labels => format!("{:?}", s.labels(&id(&root(n))).unwrap()),
        Path::Append => String::new(),
        Path::Promotion => ctx
            .value(&format!(
                "SELECT (SELECT count(*) FROM cluster_in_force \
                 WHERE digests = '{{\"run\":{n}}}') \
                 + 10 * (SELECT count(*) FROM cluster_in_force_entries \
                 WHERE name = 'tenant:run-{n}')"
            ))
            .to_string(),
        Path::KeyCeiling => {
            let kid = ctx.dropped.lock().unwrap()[&n].detached_signer().kid();
            ctx.value(&format!(
                "SELECT count(*) FROM audit_key_ceilings WHERE kid = '{kid}'"
            ))
            .to_string()
        }
        Path::ExportCursor => format!("{:?}", h.log.export_cursor("matrix").unwrap()),
        Path::Delivery => ctx
            .value("SELECT count(*) FROM checkpoint_deliveries")
            .to_string(),
        Path::NodeReport => format!("{}", {
            let rows = h.cluster.nodes().unwrap();
            rows.iter()
                .any(|r| r.report.get("run").and_then(serde_json::Value::as_u64) == Some(n as u64))
        }),
    }
}

/// Run `n` of `path` once: what the caller is told, and the id of the record it wrote.
fn run(ctx: &Ctx, h: &Handles, path: Path, n: usize) -> (Kind, String, Option<String>) {
    let rec = record(n);
    let rid = path.recorded().then(|| rec.id.to_string());
    let unit_run = |change: &dyn Fn(&dyn ChangeUnit) -> Result<(), AuditError>,
                    after: &dyn Fn(&dyn ChangeUnit) -> Result<(), AuditError>| {
        let unit = h.log.begin_change();
        let steps = change(&*unit)
            .and_then(|()| unit.chain(vec![rec.clone()], OPTS).map(drop))
            .and_then(|()| after(&*unit));
        match steps {
            Ok(()) => unit_answer(unit.commit()),
            Err(e) => (Kind::NotApplied, unit.abandon(e).error.to_string()),
        }
    };
    let none = |_: &dyn ChangeUnit| Ok(());
    let (kind, why) = match path {
        Path::Renewal => unit_run(
            &|u| u.renew(&id(&root(n)), t0() + Duration::hours(2), t0()),
            &none,
        ),
        Path::Issuance => unit_run(
            &|u| {
                let lease = id(&format!("i{n}"));
                u.register_issued(&IssuedLease::new(
                    lease.clone(),
                    None,
                    t0() + Duration::hours(1),
                    format!("binding-{n}"),
                    "https://idp.example",
                    "alice",
                ))?;
                u.record_hop_limits(
                    &lease,
                    &[HopLimit {
                        cap: 0,
                        server: "github".into(),
                        tool: "create_issue".into(),
                        limits: Limits::default().with_calls(3),
                    }],
                )
            },
            &none,
        ),
        Path::ApprovalDecision => unit_run(
            &|u| {
                u.decide_approval(&approval(n).id, true, &approver(), t0())
                    .map(drop)
            },
            &none,
        ),
        Path::ApprovalCreation => unit_run(&|u| u.create_approval(&approval(n)).map(drop), &none),
        Path::ApprovalTake => unit_run(
            &|u| {
                let a = approval(n);
                u.take_approval(
                    &a.chain_id,
                    &a.lease,
                    &a.call_hash,
                    Holder::NONE,
                    &format!("d-take-{n}"),
                    t0(),
                )
                .map(drop)
            },
            &none,
        ),
        Path::Charge => unit_run(
            &|u| {
                u.charge_windowed(&format!("d-charge-{n}"), &calls(n), &[], t0(), false)
                    .map(drop)
            },
            &none,
        ),
        Path::Refund => unit_run(&|u| u.refund(&format!("d-{n}"), t0()).map(drop), &none),
        Path::Labels => unit_run(&|u| u.hold_run(&id(&root(n))), &|u| {
            u.add_label(
                &id(&root(n)),
                &RunLabel {
                    source: "github/read_issue".into(),
                    decision_id: format!("d-label-{n}"),
                    seq: 1,
                    at: t0(),
                    left_out: false,
                },
            )
        }),
        Path::Revocation => unit_run(&|u| u.revoke(&id(&child(n)), "test", t0()).map(drop), &none),
        Path::RevocationBySelector => unit_run(
            &|u| {
                u.revoke_selected(&LeaseSelector::Chain(id(&root(n))), "test", t0())
                    .map(drop)
            },
            &none,
        ),
        Path::Append => append_answer(h.log.append(rec.clone())),
        Path::PendingRevocation => {
            write_answer(
                h.log
                    .revoke_recorded(&id(&child(n)), "test", t0(), &|_| rec.clone()),
            )
        }
        Path::Promotion | Path::KeyCeiling => {
            let change = match h.cluster.begin_change() {
                Ok(c) => c,
                Err(e) => return (Kind::NotApplied, e.to_string(), rid),
            };
            let (epoch, _) = *ctx.at.lock().unwrap();
            let step = if path == Path::Promotion {
                change
                    .record_in_force(
                        epoch,
                        &InForceDigests {
                            signed: format!("{{\"run\":{n}}}"),
                            entries: [(format!("tenant:run-{n}"), n.to_string())].into(),
                        },
                        &ctx.signer.detached_signer(),
                    )
                    .map(drop)
            } else {
                let key = ctx.dropped.lock().unwrap()[&n].detached_signer();
                change
                    .record_key_ceiling(
                        &key.kid(),
                        &key.public_key(),
                        1,
                        &ctx.signer.detached_signer(),
                    )
                    .map(drop)
            };
            match step.and_then(|()| change.chain(vec![rec.clone()], OPTS).map(drop)) {
                Ok(()) => unit_answer(change.commit()),
                Err(e) => (Kind::NotApplied, change.abandon(e).error.to_string()),
            }
        }
        Path::ExportCursor => {
            let (after, through, hash) = ctx.prepared.lock().unwrap().clone().unwrap();
            write_answer(h.log.export_commit(
                "matrix",
                &ExportProgress {
                    after,
                    through,
                    through_hash: hash,
                    last_sent: Some(through),
                },
                t0(),
            ))
        }
        Path::Delivery => {
            let (_, seq, hash) = ctx.prepared.lock().unwrap().clone().unwrap();
            write_answer(h.log.record_delivery(DeliveryKind::Checkpoint, seq, &hash))
        }
        Path::NodeReport => {
            let (epoch, _) = *ctx.at.lock().unwrap();
            write_answer(h.cluster.report("leader", epoch, &json!({ "run": n })))
        }
    };
    (kind, why, rid)
}

/// The hook point inside `path`'s transaction, after its change, for `f`.
fn inside(h: &Handles, path: Path, f: impl FnOnce() + Send + 'static) {
    match path.seam() {
        Seam::Unit => h.log.before_next_unit_chain(f),
        Seam::Append => h.log.before_next_append_commit(f),
        Seam::Write => {
            if path == Path::NodeReport {
                h.cluster_store().before_next_write_commit(f);
            } else {
                h.log.store().before_next_write_commit(f);
            }
        }
    }
}

/// The hook point just before `path`'s `COMMIT` (after every write of the transaction).
fn before_commit(h: &Handles, path: Path, f: impl FnOnce() + Send + 'static) {
    match path.seam() {
        Seam::Unit => h.log.before_unit_commit_number(1, f),
        _ => inside(h, path, f),
    }
}

/// Arm a commit fault on `path`'s transaction.
fn commit_fault(h: &Handles, path: Path, fault: CommitFault, lookup: bool) {
    match path.seam() {
        Seam::Unit | Seam::Append => h.log.fail_next_commit(fault, lookup),
        Seam::Write => {
            if path == Path::NodeReport {
                h.cluster_store().fail_next_write_commit(fault);
            } else {
                h.log.store().fail_next_write_commit(fault);
            }
        }
    }
}

impl Handles {
    /// The store handle the cluster store writes through.
    fn cluster_store(&self) -> &PostgresLeaseStore {
        self.cluster.store_for_tests()
    }

    /// The `lock_timeout` and `statement_timeout` of every transaction from now on, or the
    /// config's again.
    fn set_transaction_timeouts(&self, timeouts: Option<(StdDuration, StdDuration)>) {
        for store in [&self.store, self.log.store(), self.cluster_store()] {
            store.set_transaction_timeouts(timeouts);
        }
    }
}

/// End every backend, other than the caller's, that holds a lock in `schema`: the
/// transaction under test is the only one at that moment.
fn kill_holders(config: &PostgresConfig) {
    let admin = PostgresLeaseStore::open(config, &Fence::new()).expect("an admin handle");
    let ended = admin
        .with_raw_tx(|tx| {
            tx.value_i64(&format!(
                "SELECT count(pg_terminate_backend(p.pid))::bigint FROM \
                 (SELECT DISTINCT l.pid FROM pg_locks l \
                 JOIN pg_class c ON c.oid = l.relation \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = '{}' AND l.pid <> pg_backend_pid()) p",
                config.schema
            ))
        })
        .expect("end the backend");
    assert!(ended >= 1, "no backend held a lock in the schema");
}

/// A transaction that holds the epoch row `FOR UPDATE` (as a takeover's update holds it),
/// on its own thread, until the guard drops.
struct EpochHeld {
    release: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EpochHeld {
    fn new(config: &PostgresConfig) -> Self {
        let config = config.clone();
        let (ready, ready_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let admin = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
            admin
                .with_raw_tx(|tx| {
                    tx.batch("SELECT 1 FROM cluster_epoch WHERE id = 1 FOR UPDATE")?;
                    ready.send(()).unwrap();
                    let _ = release_rx.recv();
                    // Rolled back: nothing changed.
                    Err::<(), _>(AuditError::Storage("released".into()))
                })
                .unwrap_err();
        });
        ready_rx.recv().expect("the epoch row is held");
        Self {
            release: Some(release),
            thread: Some(thread),
        }
    }
}

impl Drop for EpochHeld {
    fn drop(&mut self) {
        self.release.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The takeover a `TakeoverInside` cell started, joined after the cell.
type Takeover = Arc<Mutex<Option<std::thread::JoinHandle<(LeaderLease, LeaderRole)>>>>;

/// Arm the takeover: inside the transaction, the other node runs the lease out and takes
/// the epoch over; its update of the epoch row waits for the transaction's share lock. The
/// hook returns once the takeover waits, so the transaction commits first.
fn arm_takeover(ctx: &Ctx, h: &Handles, path: Path) -> Takeover {
    let slot: Takeover = Arc::new(Mutex::new(None));
    let other = ctx.other.lock().unwrap().take().expect("the other node");
    let config = ctx.db.config.clone();
    let out = Arc::clone(&slot);
    inside(h, path, move || {
        let watcher = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
        let pid = watcher
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT coalesce(max(pid), 0)::bigint FROM pg_locks \
                     WHERE relation = '{}.cluster_epoch'::regclass AND granted \
                     AND pid <> pg_backend_pid()",
                    config.schema
                ))
            })
            .unwrap();
        assert!(pid > 0, "the transaction holds no lock on the epoch row");
        watcher
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
        let t = std::thread::spawn(move || {
            let mut other = other;
            let role = other.tick().expect("the other node's tick");
            (other, role)
        });
        let pid = i32::try_from(pid).unwrap();
        assert!(
            wait_blocked(&watcher, pid, 1, || t.is_finished()),
            "the takeover did not wait for the transaction"
        );
        *out.lock().unwrap() = Some(t);
    });
    slot
}

/// One cell: `path` under `fault`, run `n`. Answers what the caller was told.
fn cell(ctx: &Ctx, path: Path, fault: Fault, n: usize) -> Kind {
    let name = format!("{path:?} x {fault:?}");
    // Renew, so the node's own lease never runs out during the test.
    let role = ctx.lease.lock().unwrap().tick().unwrap();
    assert!(
        matches!(role, LeaderRole::Leader { .. }),
        "{name}: {role:?}"
    );
    let h = &ctx.handles;
    ctx.scoped(|| setup(ctx, h, path, n));
    let before = ctx.scoped(|| observe(ctx, h, path, n));
    let mut held = None;
    let mut takeover = None;
    match fault {
        Fault::None | Fault::LeaseLostAfter => {}
        Fault::LeaseLostBefore => ctx.fence.withdraw(),
        Fault::LeaseLostInside => {
            let fence = ctx.fence.clone();
            inside(h, path, move || fence.withdraw());
        }
        Fault::LeaseLostBeforeCommit => {
            let fence = ctx.fence.clone();
            before_commit(h, path, move || fence.withdraw());
        }
        Fault::TakeoverInside => takeover = Some(arm_takeover(ctx, h, path)),
        Fault::ConnectionKilled => {
            let config = ctx.db.config.clone();
            inside(h, path, move || kill_holders(&config));
        }
        Fault::LostBeforeCommit => commit_fault(h, path, CommitFault::LostBeforeCommit, true),
        Fault::CommitRefused => commit_fault(h, path, CommitFault::ServerRefused, true),
        Fault::AnswerLost => commit_fault(h, path, CommitFault::ErrorAfterCommit, true),
        Fault::AnswerAndLookupLost => commit_fault(h, path, CommitFault::ErrorAfterCommit, false),
        Fault::NotReplicated => commit_fault(h, path, CommitFault::NotReplicated, true),
        Fault::LockTimeout | Fault::StatementTimeout => {
            held = Some(EpochHeld::new(&ctx.db.config));
            // Only the write under test runs with a short timeout: a slow machine may take
            // longer for the steps before it.
            let short = StdDuration::from_millis(300);
            h.set_transaction_timeouts(Some(if fault == Fault::LockTimeout {
                (short, ctx.db.config.statement_timeout)
            } else {
                (ctx.db.config.lock_timeout, short)
            }));
        }
    }
    let (kind, why, rid) = ctx.scoped(|| run(ctx, h, path, n));
    h.set_transaction_timeouts(None);
    drop(held);
    // The timeout of the cell ended the write, and not the other one.
    match fault {
        Fault::LockTimeout => assert!(why.contains("55P03"), "{name}: {why}"),
        Fault::StatementTimeout => assert!(why.contains("57014"), "{name}: {why}"),
        _ => {}
    }
    // After the cell: what the node does next, and lead again where it lost the lead.
    match fault {
        Fault::LeaseLostAfter => {
            ctx.fence.withdraw();
            let next = ctx.scoped(|| h.log.append(record(20_000 + n)));
            assert!(
                matches!(next, Err(AuditError::LeaderFenced { .. })),
                "{name}: a write after the lease was lost: {next:?}"
            );
            let epoch = ctx.at.lock().unwrap().0;
            ctx.admit_next(epoch);
        }
        Fault::LeaseLostBefore | Fault::LeaseLostInside | Fault::LeaseLostBeforeCommit => {
            let epoch = ctx.at.lock().unwrap().0;
            ctx.admit_next(epoch);
        }
        Fault::TakeoverInside => {
            let t = takeover
                .unwrap()
                .lock()
                .unwrap()
                .take()
                .expect("the takeover ran");
            let (other, role) = t.join().unwrap();
            let (epoch, _) = *ctx.at.lock().unwrap();
            assert_eq!(role, LeaderRole::Leader { epoch: epoch + 1 }, "{name}");
            *ctx.other.lock().unwrap() = Some(other);
            // The deposed node's next write is refused by the database.
            let next = ctx.scoped(|| h.log.append(record(20_000 + n)));
            assert!(
                matches!(next, Err(AuditError::LeaderFenced { .. })),
                "{name}: the deposed node wrote: {next:?}"
            );
            ctx.lead_again();
        }
        _ => {}
    }
    assert!(
        fault.allowed(path.seam()).contains(&kind),
        "{name}: answered {kind:?} ({why}), allowed {:?}",
        fault.allowed(path.seam())
    );
    let after = ctx.scoped(|| observe(ctx, &ctx.handles, path, n));
    let changed = after != before;
    let recorded = rid.as_deref().map(|r| ctx.recorded(r));
    if let (Some(recorded), false) = (recorded, path == Path::Append) {
        assert_eq!(
            changed, recorded,
            "{name}: change {changed}, record {recorded} ({kind:?}: {why})"
        );
    }
    if path != Path::Append {
        assert_eq!(
            changed,
            fault.lands(),
            "{name}: change {changed} ({kind:?}: {why})"
        );
    } else {
        assert_eq!(recorded, Some(fault.lands()), "{name} ({kind:?}: {why})");
    }
    match kind {
        Kind::Done => assert!(
            changed || path == Path::Append,
            "{name}: a success not applied"
        ),
        Kind::NotApplied => assert!(!changed && recorded != Some(true), "{name}: {why}"),
        Kind::Unknown => {}
    }
    // Pending records reach the chain once the node leads: the next append drains them.
    if path == Path::PendingRevocation {
        ctx.scoped(|| h.log.append(record(30_000 + n))).unwrap();
        assert_eq!(
            ctx.value("SELECT count(*) FROM audit_pending"),
            0,
            "{name}: a pending record not drained"
        );
    }
    ctx.invariants(&name);
    kind
}

/// Every cell of `path`; prints the row of the table.
pub(crate) fn run_path(test: &str, path: Path) {
    let Some(ctx) = Ctx::new(test) else {
        return;
    };
    ctx.scoped(|| {
        ctx.handles.log.append(record(0)).unwrap();
        if path == Path::ExportCursor {
            ctx.handles
                .log
                .export_register(
                    &[ExportSinkSpec {
                        name: "matrix".into(),
                        max_lag_records: None,
                        start: ExportStart::Beginning,
                    }],
                    t0(),
                )
                .unwrap();
        }
    });
    let mut row = Vec::new();
    for (i, fault) in FAULTS.into_iter().enumerate() {
        if let Some(why) = path.skip(fault) {
            row.push(format!("{fault:?}: n/a ({why})"));
            continue;
        }
        let kind = cell(&ctx, path, fault, i + 1);
        row.push(format!("{fault:?}: pass ({kind:?})"));
    }
    // The whole chain verifies, read by the node as it leads.
    ctx.scoped(|| ctx.handles.log.verify_chain())
        .unwrap_or_else(|e| panic!("{path:?}: the chain does not verify: {e}"));
    eprintln!("fault matrix, {path:?}:\n  {}", row.join("\n  "));
}

macro_rules! matrix {
    ($($name:ident: $path:expr,)*) => {$(
        #[test]
        fn $name() {
            run_path(stringify!($name), $path);
        }
    )*};
}

matrix! {
    a_renewal_under_every_fault: Path::Renewal,
    an_issuance_under_every_fault: Path::Issuance,
    an_approval_decision_under_every_fault: Path::ApprovalDecision,
    an_approval_creation_under_every_fault: Path::ApprovalCreation,
    an_approval_take_under_every_fault: Path::ApprovalTake,
    a_charge_under_every_fault: Path::Charge,
    a_refund_under_every_fault: Path::Refund,
    labels_under_every_fault: Path::Labels,
    a_revocation_under_every_fault: Path::Revocation,
    a_revocation_by_selector_under_every_fault: Path::RevocationBySelector,
    an_append_under_every_fault: Path::Append,
    a_pending_revocation_under_every_fault: Path::PendingRevocation,
    a_promotion_under_every_fault: Path::Promotion,
    a_key_ceiling_under_every_fault: Path::KeyCeiling,
    an_export_cursor_under_every_fault: Path::ExportCursor,
    a_delivery_record_under_every_fault: Path::Delivery,
    a_node_report_under_every_fault: Path::NodeReport,
}

/// The hooks this suite arms exist only in test builds: each one is declared under
/// `cfg(any(test, feature = "testing"))` (on itself or on the `impl` that holds it) and is
/// `doc(hidden)`. The `testing` feature is only ever turned on by dev-dependencies, so no
/// release build has them. This reads the source, so it needs no database.
#[test]
fn the_fault_hooks_are_only_in_test_builds() {
    const GATE: &str = "cfg(any(test, feature = \"testing\"))";
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/postgres");
    let hooks = [
        ("mod.rs", "fail_next_write_commit"),
        ("mod.rs", "before_next_write_commit"),
        ("mod.rs", "set_transaction_timeouts"),
        ("log.rs", "before_next_append_commit"),
        ("log.rs", "before_unit_commit_number"),
        ("log.rs", "fail_next_commit"),
        ("nodes.rs", "store_for_tests"),
        ("import.rs", "fail_commit"),
    ];
    for (file, name) in hooks {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.trim_start().starts_with(&format!("pub fn {name}(")))
            .unwrap_or_else(|| panic!("{file}: no `pub fn {name}`"));
        // The item's own attributes and doc lines.
        let own: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .take_while(|l| {
                let t = l.trim_start();
                t.starts_with("#[") || t.starts_with("///")
            })
            .copied()
            .collect();
        assert!(
            own.iter().any(|l| l.contains("doc(hidden)")),
            "{file}: `{name}` is not doc(hidden)"
        );
        if own.iter().any(|l| l.contains(GATE)) {
            continue;
        }
        // Otherwise the `impl` that holds it carries the gate.
        let imp = lines[..at]
            .iter()
            .rposition(|l| l.starts_with("impl"))
            .unwrap_or_else(|| panic!("{file}: `{name}` is in no impl"));
        assert!(
            lines[..imp]
                .iter()
                .rev()
                .take_while(|l| l.starts_with("#[") || l.starts_with("///"))
                .any(|l| l.contains(GATE)),
            "{file}: `{name}` is not behind the testing feature"
        );
    }
    // And no crate turns the feature on outside its dev-dependencies.
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for entry in std::fs::read_dir(crates).unwrap() {
        let manifest = entry.unwrap().path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        let mut section = String::new();
        for line in text.lines() {
            if line.starts_with('[') {
                section = line.to_string();
            }
            if line.contains("attenuo-audit") && line.contains("\"testing\"") {
                assert_eq!(
                    section,
                    "[dev-dependencies]",
                    "{} turns the testing feature on outside dev-dependencies",
                    manifest.display()
                );
            }
        }
    }
}
